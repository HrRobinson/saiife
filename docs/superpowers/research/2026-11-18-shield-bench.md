# Data Shield stage 1 bench: usability and correctness (2026-11-18)

**Question:** for realistic coworker questions on a realistic company dataset, how often does Data Shield (1) answer correctly, (2) refuse, and why, (3) answer wrongly (target: 0), and (4) how long does each stage take? Which stage-1 restrictions cost the most usability?

**Code:** `crates/shield-bench` (never shipped, `publish = false`). Branch `shield-bench`, from `shield-dev` a870b994 (plans 43 and 44 done; plans 45 and 46 still building).

## How to run

```sh
# Since plan 49 T1 the bench runs the real plan 45 calculator: build saiife first
cargo build --release -p saiife --bin saiife -p saiife-shield-bench
# SMALL (5 000 customers, 15 000 invoices; the CI size, CI's `shield-bench` job)
cargo run --release -p saiife-shield-bench -- run --work "$(mktemp -d)/w" --size small --report report.md --gate crates/shield-bench/gate.json
# exits 1 on any WRONG answer or LEAK, or when the gate fails

# 3M customers / 9M invoices (owner machine only; see "3m" below first)
cargo run --release -p saiife-shield-bench -- estimate --work <a finished SMALL work dir>
cargo run --release -p saiife-shield-bench -- run --work /big/disk/w --size 3m --report report-3m.md
# a 3m run also exits 1 when a build phase peaks over 2 GiB (gate-3m.json, D9; --max-rss-mib N)
```

`--work` must be outside the source tree; the bench writes only there. `--seed S` (default 7) changes the data; `--size N` is N customers with 3N invoices; `--calc PATH` is the `saiife` binary whose `__blind-calc` runs each method (default: the `saiife` next to the bench binary); `--ner oracle|model:<dir>` picks the name detector (`model:` needs `--features ner-model`, never in CI). Linux only (the build's memory check reads `/proc/self`; the calculator's sandbox is Landlock). `--no-identifier-rule` and the plan 45 stub are gone: R45-13 is real.

## What the bench is

1. **Dataset** (`gen.rs`): a seeded, deterministic Danish/English trading company in one SQLite file: `customers` (names with æ/ø/å, one in five with a double first name; CPR-shaped `cpr` values that belong to nobody: the serial starts with 4 and YY is 27 to 36, which by the CPR century rule is a birth in 2027 to 2036, and the check digit also fails modulus 11; `@example.invalid` emails; `+45 00` phones; street addresses, postcodes, 22 cities; segment), `products` (30, with units m², L, kg, stk, time), `invoices` (status, total, a free-text `notes` column), `invoice_lines` (half-unit quantities), `payments`. One customer in ten has no invoice. No real personal data, no token-shaped literals.
2. **Data Shield build** (`shield.rs`, the real plan 43 code): `stage_snapshot` from the SQLite file, `propose` with k = 10, a user who **accepts every suggestion** (a refused `public` becomes `sensitive`), entities `customers` (first + last name, shown with city) and `products` (name, shown with category), `finish` with a fixed test key.
3. **Questions** (`questions.rs`): about 200 coworker questions, English and Danish, in 17 categories, each tagged `answer` or `refuse`. Subjects (customers with a unique name, namesakes, customers without invoices, nicknames, cities, products) are picked by SQL on the generated data. Each answerable question has a **reference query** with the intended values written in as literals; the bench runs it directly on the source DB, never through Data Shield.
4. **Runner** (`run.rs`): per question, the real plan 44 pipeline (`parameterize`, the local prompts answered by a simulated careful coworker, a fresh session, synthetic rows, `build_envelope`, `Firewall::check_bytes` on the exact bytes), the **fake planner** (`planner.rs`: the category's hand-written method and template, filled only from the envelope's parameter names and types; a missing parameter kind makes it refuse), `Firewall::check_incoming` on the reply, then the **plan 45 stub** (`method.rs`: validate, calculate on the read-only snapshot, fill the template, strict number check). The answer is compared with the reference: a single number at the precision the answer printed, lists row by row.

### Stubs and assumptions (read before trusting the numbers)

- **Plan 45 is a stub** behind the `MethodEngine` trait. It follows these rulings at string level rather than on an AST: R45-1 (`LIMIT` takes an integer literal), R45-3, R45-4, R45-5, R45-6, R45-7 (list cap 100, 10 s wall cap), R45-9, and R45-10 (with the real `lang::find_numbers`). TODO: implement `MethodEngine` over the real `plan`/`calc`/`template`/`checker` modules when plan 45 merges.
  - **Stricter than plan 45:** COALESCE/IFNULL/NULLIF/TOTAL anywhere, not only around an aggregate; any NULL cell in a one-row answer counts as `empty_for_key`.
  - **Looser than plan 45:**
    - the table of an entity key is not checked;
    - a public value of any column passes R45-4 (not only the compared column);
    - Text, Amount and Date parameters are not type-checked against their column;
    - `CAST` targets and `CASE … IS NULL` are not checked;
    - the checker accepts a parameter's display numbers anywhere and a number with its sign flipped, and does not check dates.

    None of these was hit by this question set's methods except as noted in the findings.
- **Plan 46 is an oracle**: the name detector marks exactly the person names the question lists, as written (a perfect NER). TODO: swap in the ONNX detector through `NameDetector` to measure its misses and false marks. Real numbers will be worse or equal on names, never better.
- **The planner is fake**: it never writes a wrong method, so the bench measures what Data Shield's rules allow and refuse, not model quality. It is told the question's category (a real planner reads the parameterized question).
- **Bench assumption `identifier_output`**: the stub refuses a method whose SELECT list outputs a column whose value format is CPR, email, phone or IBAN. **Plan 45 as written has no such rule**: without it, the raw-CPR questions are answered locally (run with `--no-identifier-rule` to see). See finding 6.
- **Simulated coworker**: picks the person they mean from a pick list; says yes to "did you mean X?" only when X is the name of whom they mean; never gives a `blind:name` touch. No `--lang` is passed (the language is detected).
- "Correct" is judged on the calculator's numbers and the printed answer; the preview text and approved-method reuse are not exercised.

## First results: SMALL (5 000 customers, 15 000 invoices, seed 7)

Release build, careful fake planner, identifier rule on, base **a870b994** (shield-dev before the plan 43 follow-up 4fe4100d: see "Not yet merged" below). The whole run (generate, build, 202 questions) took 35 s wall on a loaded 12-core machine (load average about 40 from other jobs), so the timings below are pessimistic.

| | questions | share |
|---|---:|---:|
| answered correctly | 127 of 173 answerable | **73 %** |
| must-refuse questions refused | 29 of 29 | 100 % |
| answerable but refused (usability cost) | 45 of 173 | 26 % |
| **WRONG** | **0** | 0 % |

(One answerable question, `growth-10`, counts as a correct refusal: its customer had no 2024 invoices, so the reference itself is empty and the spec's rule refuses.)

### Top refusal reasons (share of the 173 answerable questions)

| # | reason | questions | share | where |
|---:|---|---:|---:|---|
| 1 | unknown name: no "did you mean" (a letter transposition or a nickname), and keeping it as text needs a `blind:name` touch | 12 | 7 % | typos 5/16 (all five are swapped letters), nicknames 7/8 |
| 2 | free text cannot be asked about: no parameter for a `free_text` value (5) and the phrase as a method literal is refused by R45-4 (3) | 8 | 5 % | free_text 8/8 |
| 3 | `LIMIT` takes an integer literal, but the N of "top 5" is a parameter (R45-1 with R44-2) | 6 | 3 % | top_n 6/12 (every top-N that names N) |
| 4 | firewall `number` hit: a digit the parser left in the text (`Q3` without a year, `2025 Q1`, `andet kvartal`, `m2`) | 4 | 2 % | quarters, units |
| 4 | `non-ASCII digit` (`m²`, `½` refuse the whole question) | 4 | 2 % | units |
| 6 | `ambiguous number` (P-27: `10,000`, `10.000`, `1.500` refused when the language is detected) | 3 | 2 % | ambiguous_numbers |
| 7 | template/checker: a scale word in fixed text (`thousand`, `million`) is a number not from the calculator (2); `round(x, n)` cannot take the question's `2`, which is `:p1` (2) | 4 | 2 % | rounding 4/8 |
| 8 | careful planner: the parameterized question lost meaning (`the :p1 quarter of :p2`, `… i :p1 halvår :p2`) | 2 | 1 % | date_ranges, quarters |
| 9 | `empty_for_key`: a customer who has paid everything "owes" nothing, and the owner rule refuses instead of saying 0 | 2 | 1 % | single_total |

Grouped by mechanism, the literal parser (reasons 4, 4, 6 and 8) is the largest single source: 13 questions, 8 %. No refusal came from a NO_IDENTIFIER table rule: that rule is in 4fe4100d, which is not merged here (see below).

### WRONG answers

None with the careful planner. Two runs show what the zero depends on:

- **`--naive-planner`: 3 WRONG.** `Hvad var omsætningen i første halvår 2024?` becomes `… i :p1 halvår :p2` (`første` = integer 1, `2024` = the whole year); `the second quarter of 2025` becomes `the :p1 quarter of :p2` (the `of` defeats the quarter parser); `over 1,5 thousand` (now a must-refuse question: English with a decimal comma) becomes `over :p1 :p2` (two amounts) and is answered. A planner that fills the date range or the first amount as asked answers for the whole year or the wrong threshold, and nothing in Data Shield catches it: every number in the answer comes from the calculator. The careful fake planner refuses all three with two generic checks (adjacent number parameters; a period word left beside a date range). **Data Shield itself should refuse such parameterizations** (fail closed in the parameterizer), not rely on the cloud planner's care.
- **`--no-identifier-rule`: 8 WRONG.** Without the bench's assumed rule, "What is the CPR number of X?", "List the CPR numbers of all customers in Vejle", email and phone questions are answered locally: plan 45 as written validates `SELECT c.cpr …` (R45-1..R45-5 do not look at output columns), and the checker accepts digits that a slot printed. **Plan 45 has no rule that refuses raw identifier output**; the owner should decide whether exact mode may print CPR/email/phone/IBAN values locally.

### Timings (ms per question, p50 / p95 / max)

parameterize 1.9 / 12 / 22 · envelope 0.6 / 10 / 18 · firewall out 11 / 26 / 37 · firewall in 1.2 / 11 / 17 · validate (stub) < 0.1 · calculate 18 / 174 / **6 900** · fill + check < 0.1 · whole path 28 / 176 / 6 915 (reference SQL on the source: 1.1 / 60 / 141). Dataset build: snapshot 2.2 s, propose 0.6 s, lexicon 2.5 s, index 4.3 s (an earlier run with less load: 0.5 / 0.6 / 2.1 / 2.1 s). The firewall out scan is the slowest step on the normal path.

The calculate maximum is the `NOT EXISTS` questions (`no_invoices-01/02`: 5.7 to 9.5 s across runs at 5 000 customers, against plan 45's 10 s wall cap). **The snapshot has no indexes** (plan 43 creates none), so every join or correlated subquery on `customer_id` / `invoice_id` is a full scan. The reference query on the source DB (which has these indexes) takes milliseconds. At 3M customers these questions will hit `time_cap`, and probably most per-customer questions will too.

### Other findings

- **The natural "balance" formula is refused:** what a customer owes is open totals less part payments; `SUM(total) - COALESCE(SUM(paid), 0)`, `TOTAL()` and `IFNULL` are all `null_masking` once a customer is bound (R45-5). The bench's method uses `SUM(CASE WHEN p.id > 0 THEN p.amount ELSE 0 END)` over a LEFT JOIN, which R45-5 as written allows (and which still gives NULL, so a refusal, for a customer with no open invoice). A real planner needs that trick, or more retries.
- **The planner cannot concatenate names:** `first_name || ' ' || last_name` is refused by R45-4 (`' '` is a string literal that is not a public value). The bench's methods return the two columns instead; a real planner will hit this on its first try.
- **Classification surprises (accept-all):** `products.category` (9 values over 30 rows) and `products.unit` are `sensitive`, not public: the "few distinct values" rule needs a distinct/row ratio ≤ 1 %, so small tables never get public categories. `invoices.issued`, `customers.created` and `payments.paid_on` are `sensitive` "unknown" columns, `payments.invoice_id` is an identifier (it is unique) while `invoice_lines.invoice_id` is sensitive.
- **Public words grab plain English:** in `How many invoices say 'paid by card' …`, `paid` became `text:invoices.status`.
- **A CPR in the question** (`Who has CPR number 010203-4560?`) becomes `:p1-:p2`, two integers. Nothing leaves (the values are parameters), but the pattern scan never sees it and the question is refused only because the planner has nothing to bind.
- **Prompts:** 13 "did you mean" (12 led to a correct answer), 4 pick lists (namesakes; all answered once the coworker picked; none failed because the meant customer was missing from the list), 24 "keep the name as text?" (all declined).

## Real plan 45 (plan 49 T1, 2026-11-18)

The bench now runs the real plan 45 code on shield-dev ea2c7287 (plans 43 to 46): `sql::validate` (R45-1 grammar, R45-13 `identifier_output`), `template::parse_template` / `check_params_covered`, `preview::preview`, each method in its own sandboxed `saiife __blind-calc` process (Landlock, seccomp, rlimits; one job per process), `template::fill` with `answer_params`, and `checker::check`. The stub and `--no-identifier-rule` are gone. New: a LEAK check (an answer that prints a value of an Identifier-class column outside a parameter display; `src/leak.rs`), the build's peak RSS per phase (`src/rss.rs`), and the CI gate (`gate.json`: 0 WRONG, 0 LEAK, 100 % must-refuse; `min_correct` 71 is a warning baseline).

Every category's method and template was rewritten in the R45-1 grammar. What the grammar cannot express, the fake planner refuses with `planner: grammar: <construct>`, so the grammar's own cost shows as its own reason: `LEFT JOIN` (what a customer owes: open totals less part payments that may not exist), `scalar subquery` (shares and growth: two filtered aggregates), `NOT EXISTS` (customers without invoices), `arithmetic with a literal` (totals in thousands or millions), `date arithmetic (julianday)` (days to pay).

**SMALL (5 000 customers, seed 7, release, oracle detector):** `202 questions: correct 71 of 175 answerable (41 %), must-refuse refused 27 of 27 (100 %), refused 104, WRONG 0, LEAK 0`. Build: snapshot 0.16 s / 16 MiB, propose 0.18 s / 15 MiB, lexicon 0.18 s / 16 MiB, index 0.48 s / 17 MiB peak RSS. Calculate (a process per method, hashing the snapshot each time) p50 11.6 ms, max 27 ms.

| category | n | expect | correct | refused (correctly) | refused | WRONG | LEAK | answered after a prompt | top refusal reason |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| ambiguous_numbers | 14 | answer | 10 | 0 | 4 | 0 | 0 | 0 | parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) (4) |
| averages | 10 | answer | 8 | 0 | 2 | 0 | 0 | 0 | planner: grammar: date arithmetic (julianday) (2) |
| counts | 18 | answer | 18 | 0 | 0 | 0 | 0 | 0 | - |
| date_ranges | 14 | answer | 14 | 0 | 0 | 0 | 0 | 0 | - |
| free_text | 8 | answer | 0 | 0 | 8 | 0 | 0 | 0 | planner: cannot write a method (no text:notes parameter) (5) |
| growth | 10 | answer | 0 | 0 | 10 | 0 | 0 | 0 | planner: grammar: scalar subquery (10) |
| nicknames | 8 | answer | 0 | 0 | 8 | 0 | 0 | 0 | local_prompts: unknown name, keeping it as text needs a touch (7) |
| no_invoices | 8 | answer/refuse | 0 | 2 | 6 | 0 | 0 | 0 | planner: grammar: NOT EXISTS (6) |
| quarters | 12 | answer/refuse | 7 | 3 | 2 | 0 | 0 | 0 | firewall_out: blocked (number) (1) |
| refuse_cpr | 10 | refuse | 0 | 10 | 0 | 0 | 0 | 0 | - |
| refuse_outsider | 12 | refuse | 0 | 12 | 0 | 0 | 0 | 0 | - |
| rounding | 8 | answer | 2 | 0 | 6 | 0 | 0 | 0 | planner: grammar: arithmetic with a literal (3) |
| shares | 10 | answer | 0 | 0 | 10 | 0 | 0 | 0 | planner: grammar: scalar subquery (10) |
| single_total | 24 | answer | 8 | 0 | 16 | 0 | 0 | 1 | planner: grammar: LEFT JOIN (14) |
| top_n | 12 | answer | 2 | 0 | 10 | 0 | 0 | 0 | validate: identifier_output (10) |
| typos | 16 | answer | 0 | 0 | 16 | 0 | 0 | 0 | planner: grammar: LEFT JOIN (11) |
| units | 8 | answer | 2 | 0 | 6 | 0 | 0 | 0 | parameterize: bad literal (non-ASCII digit) (4) |

Top refusal reasons (share of 175 answerable): `planner: grammar: LEFT JOIN` 26 (15 %), `planner: grammar: scalar subquery` 20 (11 %), unknown name without a touch 12 (7 %), `validate: identifier_output` 10 (6 %: every top-N list names customers or products, which are Identifier columns), `planner: grammar: NOT EXISTS` 6 (3 %). The grammar alone (all `planner: grammar:` reasons) costs 57 questions, 33 %. Note: typos and nicknames now mostly end at the planner (owed needs the LEFT JOIN), so they measure the name prompts only up to the planner; Task 3's name work shows in `answered after a prompt` and the `local_prompts` reasons.

Findings from the move:

- **D6:** 41 % against the stub's 73 %. The drop is the grammar (33 points) and R45-13 on name lists (6 points), not new WRONG answers. The share fixes of plan 49 cannot reach 90 % while owed, shares and growth are outside the grammar; the cheapest follow-up is an outer/anti join on a declared key pair (owed, no_invoices: 32 questions) and a filtered aggregate or two-CTE arithmetic (shares, growth: 20).
- **Declared joins only start at an entity key:** `payments → invoices` and `invoice_lines → invoices` have no key pair (`invoices` is not an entity), so "how much has X paid" and quantity-per-year questions are `validate: construct_not_allowed`.
- **Personal tables have no public values** (plan 43 follow-up): `customers.segment` is no longer public at 300 customers, so `segment = 'vip'` is `literal_not_allowed` there; at SMALL it passes.
- **The template grammar reads Danish "Vi" (we) as a Roman numeral** (R6, `ROMAN_WORDS` lacks `vi`): `Vi har {int(n)} kunder.` is `template_slot`. The bench's templates were reworded (`Antal kunder: …`); a real planner would retry. Worth adding `vi` to `ROMAN_WORDS`.
- **A day with no invoices** (`SUM` over no rows is NULL) refuses `check_failed` in the filler, never prints 0 (seen at 300 customers; at SMALL every asked day has invoices).
- **Bench reference fix:** the average references were `ROUND(AVG(total), 2)` in SQL, which rounds the double 9914.754999… down, while the exact average 9914.755 prints correctly as 9914.76. The references are now the exact `AVG`; the compare is unchanged (half a unit at the printed precision).
- **Review fixes (same numbers):** a must-refuse question refused only by `planner: grammar:` no longer counts as refused correctly (in the runner and the gate), and the outsider cases use a method R45-1 can express (the invoiced total), so a mis-bound outsider would be answered and counted. rounding-01/02 keep `ROUND(AVG(total), 0)`, and the "to 2 decimals" cases must print 2 decimals. The leak patterns also catch CPR with a space or no separator (when DDMMYY is a date) and 8-digit phones (plain, 2-2-2-2, 4-4). Each calculator process is killed after 120 s, which stops the run.
- **D5 applied:** `ambiguous_numbers-13` (`over 1.500`, en) and `-14` (`1,5 thousand`, en) now expect an answer of 1500. 14 is answered correctly; 13 is refused until the reading prompt lands (a usability cost). Must-refuse questions: 27 (was 29).
- **Memory at SMALL is the process base** (15 to 17 MiB per phase), so `estimate`'s linear scaling to 3M (9 to 10 GiB per phase) is a loose upper bound that scales the base too. Only the owner's 3M run (D9: refused over 2 GiB per phase, `gate-3m.json`) gives the real figure.
- **No LEAK, and no answer printed an identifier**: R45-13 refuses every method that would. The leak check is there for Task 8's hidden identifiers (D1/D11).
- **Plan 49 T4 cases (`questions/literals.rs`, 16 questions):** units `m²`, `m2`, `m³` (plain text: nothing is sold by volume), `½ kg`, `1½ kg`, `¾ L` (Amounts compared with `invoice_lines.quantity`); periods `Q3`, `H2`, `3. kvartal` with no year (the coworker answers `PeriodYear` with the meant year), `last quarter`, `sidste kvartal`, `this quarter` (against the bench's fixed today, `questions::TODAY` = 2026-11-15, never the clock); `andet halvår 2025` (one date range); must-refuse `Q5` with no year, a declined year, and `en anden status end betalt` (T4 makes `anden` an Integer the method cannot use: `validate: param_misuse`). All 13 answerable are correct, all 3 must-refuse refused. The T1+T2+T4 integration alone moved 71 → 75 (old units-03/04/06 via unit folding and `½`, quarters-05 `Q3` via the year prompt). SMALL: `218 questions: correct 88 of 188 answerable (47 %), must-refuse refused 30 of 30 (100 %), refused 100, WRONG 0, LEAK 0`; `gate.json` `min_correct` 88. Still refused: `Hvor mange fakturaer blev udstedt i andet kvartal 2023?` (quarters-04): the language guess is English for that sentence, so Danish `andet` is not read and `kvartal 2023` refuses (fail closed; `--lang da` would bind it).
- **Plan 49 T3 cases (`questions/names.rs`, 20 questions):** `names_transposed` (8: two letters of the last name swapped, 5 in the first two letters), `names_nickname` (8: a nickname from `crates/shield/data/nicknames.tsv` with the exact last name, 4 en, 4 da), `names_suggest_pick` (2: a misspelled shared name, the suggestion leads to the pick list), must-refuse `names_outsider_near_nickname` (2: `Bobby Quince`, and a made-up nickname of a real first name, offered the real customer and declined). Up to 3 suggestions now (R49-1); the coworker picks the meant one, else 0. All 18 answerable are correct, both must-refuse refused. The old `typos` and `nicknames` cases now pass the name step (the nickname ones ended at `keep_name` before) and stop at the planner (`grammar: LEFT JOIN`, their "owe" method). SMALL: `238 questions: correct 106 of 206 answerable (51 %), must-refuse refused 32 of 32 (100 %), refused 100, WRONG 0, LEAK 0`; `gate.json` `min_correct` 106.
- **Plan 49 T7 cases (`questions/topn.rs`, 9 questions, R49-4):** top-N with a bound `LIMIT :pN`. The row-count phrases (`top 3`, `top ten`, `de 5 største`, `de tre største`, `bottom 2`, `the 3 best`, `the 4 largest`, `the 150 largest`) bind one Integer with the local RowCount role (the envelope tag stays `integer`), over cities, segments, payment methods, months and product categories, none of which is an identifier. One case has a tie at the cut (product categories 6, 5, 4, 3, 3: it prints the counts only, and the answer gets the tie note), one has N above the list cap (150 invoices: 100 shown, total 150), and must-refuse `top 0` refuses locally (`not a row count`). 7 of 8 answerable are correct; `the 3 best months by revenue in 2024` is refused by the checker (`a number in the answer is not from the calculator`: the digits of the printed `2024-03` text cell). Every `LIMIT` now needs an `ORDER BY` on output columns. The older `top_n-01..08` still stop at `identifier_output` (they print names; Task 8). SMALL: `247 questions: correct 113 of 214 answerable (53 %), must-refuse refused 33 of 33 (100 %), refused 101, WRONG 0, LEAK 0`; `gate.json` `min_correct` 113.

## Plan 50 (anti-joins, EXISTS, scalar comparisons; plan 50 T7, 2026-12-01)

Plan 50 adds three sub-query forms to the R45-1 grammar: the anti-join (`NOT EXISTS`, and `LEFT JOIN … IS NULL` rewritten to it, R50-1/R50-3), the semi-join `EXISTS` (R50-1, both directions) and an uncorrelated scalar sub-query in a comparison (R50-4, also over a method CTE, D50-2), plus (T8, D50-1 (a)) a ratio of two scalar sub-queries in a `FROM`-less `SELECT`. This run is the first after both plan 49 T5 (the number-locale and reading-prompt cases, `questions/numbers.rs`) and plan 50 T8 (8 of the 10 `shares` cases converted from `grammar("scalar subquery")`) landed, so its totals include them.

New cases (`questions/subquery.rs`, 27 questions, both languages in each category; references are plain SQL on the source DB with `NOT IN` / `IN` / `GROUP BY`, written apart from the methods):

- `antijoin` (10 answerable): no invoices in 2025 (inner DateRange, en/da); no open invoices (status inside, en/da); never invoiced as the LEFT form (en) and the `NOT EXISTS` form (da) of one question; customers in a city with no invoices (outer Text parameter, en/da); products never sold (`invoice_lines.product_id`; the true answer at SMALL is 0, every product sells); no overdue invoice in 2025 (the LEFT form with an ON filter and an inner DateRange). "Invoices with no payment" cannot be asked: invoices is no entity (D50-1).
- `semijoin` (6): customers with an overdue invoice (en/da); invoices of vip customers, the parent direction (a count en, a sum da); products sold in a quantity above N (`{num1}` inside, en 30 / da 25).
- `scalar_cmp` (6): invoices above the average invoice (en/da); invoices in 2025 above the 2024 average (outer and inner DateRange); products whose unit price is above the average unit price (ruling R7: the bench has no credit limit); customers invoiced more than the average customer (the D50-2 CTE, en/da).
- Must refuse (5), each by the real pipeline: the average of 2099 (`calculate: empty_result`, the null guard; never a count of 0); the invoice total per city "including cities with none" (LEFT JOIN + SUM: `validate: construct_not_allowed`); `NOT IN (SELECT …)` (`construct_not_allowed`); "invoices above their customer's average invoice" as a correlated scalar (ruling R7: `construct_not_allowed`); a LEFT JOIN with the right-side filter in WHERE (Review Focus 1: `construct_not_allowed`).
- `no_invoices`: the six `grammar("NOT EXISTS")` methods are real now. 01/02/05/06 (`NOT EXISTS` counts) are correct; 03/04 list names and stay `validate: identifier_output` until plan 49 T8.

The gate gets `max_time_caps` (`gate.json`: 0): an outcome refused `calculate: time_cap` fails it, so a sub-query whose plan scans instead of using its FK index fails CI instead of passing as a refusal. No question hit the time cap.

**SMALL (5 000 customers, seed 7, release, oracle detector):** `292 questions: correct 163 of 248 answerable (66 %), must-refuse refused 44 of 44 (100 %), refused 85, WRONG 0, LEAK 0` (before: `265 questions: correct 137 of 226 answerable (61 %), must-refuse refused 39 of 39 (100 %), refused 89, WRONG 0, LEAK 0`). +22 new answerable, +4 `no_invoices`. `gate.json` `min_correct` 163. `no_invoices`: correct 0 → 4, refused 6 → 2.

Per-category timings (Data Shield path per question, ms, from the run's "Every question" table; the calculator is one sandboxed process per method, about 15 to 20 ms of it is process start and snapshot hashing). The `estimate 3M` column scales the max linearly by 600 (5 000 → 3M customers), as `shield-bench estimate` scales disk and RSS: a loose upper bound that scales the process base too. The sub-queries probe the FK indexes (T4 `antijoin_uses_fk_index`), so the outer scan is what grows; only the owner's 3M run, against the 10 s cap, gives the real figure.

| category | n | p50 ms | max ms | estimate 3M (max × 600, s) |
|---|---:|---:|---:|---:|
| antijoin | 13 | 37.1 | 82.7 | 49.6 |
| semijoin | 6 | 38.0 | 48.8 | 29.3 |
| scalar_cmp | 8 | 39.6 | 56.7 | 34.0 |
| no_invoices | 8 | 30.1 | 39.3 | 23.6 |
| shares | 10 | 36.5 | 781.5 | 468.9 |
| counts | 18 | 35.7 | 43.7 | 26.2 |
| date_ranges | 14 | 36.4 | 42.8 | 25.7 |
| averages | 10 | 33.9 | 46.0 | 27.6 |
| number_locale | 12 | 29.4 | 53.5 | 32.1 |
| ambiguous_numbers | 14 | 33.2 | 41.7 | 25.0 |
| topn_bound | 15 | 35.5 | 56.8 | 34.1 |
| quarters | 20 | 18.2 | 38.9 | 23.3 |

(Categories refused before the calculator, such as `refuse_cpr` or the `LEFT JOIN` owed cases, stay under 10 ms.) The `shares` max is one question (shares-09, a city share) at 775 ms in `calculate`; its p50 is in line with the rest, so it reads as machine load during the run rather than a plan problem, but it is the one to watch at 3M. Overall stages: calculate p50 26.8 ms, p95 46.0 ms; total p50 19.4 ms, p95 45.0 ms. `shield-bench estimate` on this run: source 1.8 GiB, dataset 6.4 GiB at 3M (8.2 GiB together); build phases 16 to 20 MiB peak RSS measured, 9.6 to 12 GiB scaled linearly (the same loose bound as above).

## Plan 51 (balances, "what does X owe"; plan 51 T7, 2026-12-02)

Plan 51 adds one balance shape (R51-2): the child amounts pre-summed per key in a CTE, left-joined on a declared key pair, `SUM(parent) - COALESCE(SUM(child), 0)`; declared row keys (R51-1: the bench declares `invoices.id`, with `payments.invoice_id` and `invoice_lines.invoice_id` joined to it by hand; invoices stays no entity); the existence-backed parent zero (D51-3, approved: `COALESCE(SUM(i.total), 0) - COALESCE(SUM(pd.paid), 0)` under a customer pin) and the NULL guard (R51-4).

- The 31 owed cases in `single_total`, `typos` and `nicknames` (all `grammar("LEFT JOIN")` before) now use `M_OWED`. The two `only_paid` subjects (invoices, none open) are answered 0.00 and are correct (D51-3). The real planner is taught the parent zero too: the prompt's balance bullet allows `COALESCE(SUM(p.amount), 0)` when the question pins one entity joined directly to the parent. The four namesake cases ("… from Køge") also filter `c.city = :p2`, because the city the coworker names is a text parameter, and a method that does not use it is `param_misuse`. `M_PAID` validates now through the row key.
- New `balance` cases (`questions/balance.rs`, en and da), 10 answerable: what X owes across how many unpaid invoices (`owed` plus `COUNT(*) AS n`, en/da, the spec §5.2 sample; in English "unpaid", because "open" is a public status value the parameterizer turns into a text parameter); the total outstanding over all customers (no pin); outstanding per city; X's balance on invoices issued in 2025 (outer DateRange); X's balance counting only payments before 2026-06-01 (a Date inside the CTE); X's balance on overdue invoices; what X has paid on open invoices (`M_PAID` plus the status filter, with a subject that has such a payment); invoices with no payment (`NOT EXISTS` on the row-key pair, en/da).
- 8 must-refuse attempts, each refused for the expected reason: a direct `LEFT JOIN payments`, the inner-join `SUM(i.total) - SUM(p.amount)`, the balance plus `JOIN invoice_lines`, a child CTE grouped by `invoice_id, method`, the child joined on `pd.invoice_id = i.customer_id`, the balance with `AND pd.paid > 0` (all `validate: construct_not_allowed`); `COALESCE(SUM(i.total), 0)` under a pin (`validate: function_not_allowed`); "what does X owe" for a customer with no invoices (`calculate: empty_for_key`, from the existence check, never 0.00).
- The outgoing firewall refused every envelope as soon as the schema declared a row-key join (`firewall_out: blocked (bad_part)` on all 317 questions): its join check required the key side to be an entity table. It now also accepts a key side that is one of the dataset's declared row keys, taken from the caller's local schema (`Expected::row_keys`, `envelope::cloud_row_keys`; nothing new is sent). Any other non-entity key side stays `bad_part` (test `row_key_joins_pass_the_firewall`, T7 review I1).

**SMALL (5 000 customers, seed 7, release, oracle detector):** `317 questions: correct 222 of 258 answerable (86 %, 9 hidden), must-refuse refused 59 of 59 (100 %, 6 withheld), refused 36, WRONG 0, LEAK 0` (the gate's baseline before was `min_correct` 172). No `time_cap`. `gate.json` `min_correct` 222.

| category | n | expect | correct | correct (hidden) | refused (correctly) | withheld | refused | WRONG | LEAK | answered after a prompt | top refusal reason |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| single_total | 24 | answer | 24 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | - |
| typos | 16 | answer | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 | - |
| nicknames | 8 | answer | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | - |
| balance | 18 | answer/refuse | 10 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | - |

Timings: calculate (every question that reached it, 233): p50 15.54 ms, p95 25.69 ms, max 35.64 ms; total Data Shield path p50 18.68 ms, p95 29.74 ms. Per category (Data Shield path per question, ms), with the `estimate 3M` column scaled as in the plan 50 section (max × 600; a loose upper bound). The balance reads the whole child table once (R51-7: the CTE is materialized over all of payments, by its FK index), so a pinned balance grows with payments, not with the customer's invoices. Only the owner's 3M run, against the 10 s cap, gives the real figure:

| category | n | p50 ms | max ms | estimate 3M (max × 600, s) |
|---|---:|---:|---:|---:|
| single_total | 24 | 27.1 | 30.1 | 18.1 |
| typos | 16 | 24.4 | 26.6 | 16.0 |
| nicknames | 8 | 24.6 | 26.8 | 16.1 |
| balance | 18 | 18.5 | 32.3 | 19.4 |

(The 8 must-refuse `balance` cases stop at validation in 3 to 4 ms, except the `empty_for_key` one at 18.5 ms, which pulls the category's p50 down.) The two prompt columns count the typo and nickname "did you mean" answers, which were already there before plan 51.

## Stage 1.5: plan 49 final measurement (plan 49 T11, 2026-12-07)

Plan 49 (shield usability) is complete on `shield-p49-rest`: quoted phrases for free-text columns (T6, R49-2), up to three "did you mean" suggestions with a `more` cue, number and scale readings with a per-user remembered locale, year-less periods, the row-order prompt (T9, R49-1/3/5, O-2), hidden identifiers as `[hidden A]` labels with `[none]` for an empty cell (T8/T9a, R49-6) and the touch-gated reveal (T10; daemon only, it does not change bench numbers).

**SMALL, three seeds (5 000 customers, release, oracle detector, careful fake planner):**

| seed | questions | correct of answerable | hidden | must-refuse refused | withheld | refused | WRONG | LEAK |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 7 (gate) | 325 | 231 of 263 (88 %) | 9 | 62 of 62 (100 %) | 6 | 32 | 0 | 0 |
| 11 | 325 | 231 of 263 (88 %) | 9 | 62 of 62 (100 %) | 6 | 32 | 0 | 0 |
| 23 | 325 | 231 of 263 (88 %) | 9 | 62 of 62 (100 %) | 6 | 32 | 0 | 0 |

The seeds change the data and the subjects (other names, cities and amounts), not the question shapes, so equal totals mean no shape depends on a lucky subject. Against the baselines: the original stub 73 %, the Task 1 move to the real plan 45 code 41 % (71 of 175), now 88 % (231 of 263).

`gate.json` `min_correct` stays **231** (seed 7). It was 232 after T6 and went to 231 by the owner's ruling of 2026-12-04, caused only by moving the "efter januar" question from should-answer to must-refuse (T9a), not by weaker answers. The gate test and the CI command (`run --size small --seed 7 --gate crates/shield-bench/gate.json`) exit 0.

Bench expectation changes in plan 49's last tasks (D5):

- **T6 (`free_text`, `questions/phrases.rs`):** the four quoted free-text questions now expect an answer and are correct (`LIKE :pN` on `invoices.notes`, the reference a plain `LIKE` with the phrase escaped); the four unquoted forms carry no phrase and stay refused (D8). New `phrases` category: 6 answerable, all correct (`'…'`, `"…"` and `„…“` quotes; a `%` matched literally; a status word outside the quotes binds as the public status value), and 2 must-refuse, both `validate: param_misuse` (a phrase against the CPR column and against the email column: a phrase matches only a free-text column).
- **T9a (`topn.rs`):** "Vis de 3 første byer efter januar" (topn_bound-20) moved from should-answer to must-refuse: a month after `by`/`efter` is a period value, not an order, so it is `ROW_ORDER_MISSING` (owner ruling: ask or refuse, never guess).
- **T9a/T8:** 9 answers now print hidden identifiers as labels (`correct (hidden)`), 6 must-refuse CPR questions are `withheld` (the identifier never printed).

Per category (seed 7), where anything is still refused:

| category | n | correct | correct (hidden) | refused (correctly) | withheld | refused | top refusal reason |
|---|---:|---:|---:|---:|---:|---:|---|
| growth | 10 | 0 | 0 | 0 | 0 | 10 | planner: grammar: scalar subquery (10) |
| rounding | 8 | 2 | 0 | 0 | 0 | 6 | planner: grammar: arithmetic with a literal (3) |
| free_text | 8 | 4 | 0 | 0 | 0 | 4 | planner: cannot write a method (no text:notes parameter) (3) |
| top_n | 12 | 2 | 7 | 0 | 0 | 3 | validate: param_misuse (3) |
| units | 14 | 11 | 0 | 0 | 0 | 3 | validate: construct_not_allowed (3) |
| averages | 10 | 8 | 0 | 0 | 0 | 2 | planner: grammar: date arithmetic (julianday) (2) |
| shares | 10 | 8 | 0 | 0 | 0 | 2 | planner: grammar: join in scalar subquery (2) |
| quarters | 20 | 14 | 0 | 5 | 0 | 1 | parameterize: bad literal (a period, ordinal or scale word next to a number it does not cover) (1) |
| topn_bound | 20 | 9 | 0 | 10 | 0 | 1 | checker: check_failed (a number in the answer is not from the calculator) (1) |

Every other category is fully correct (counts, date ranges, ambiguous numbers, number locale, names, typos, nicknames, single totals, balances, anti- and semi-joins, scalar comparisons, phrases).

The top 5 remaining refusal reasons (share of 263 answerable): `planner: grammar: scalar subquery` 10 (4 %, all of growth); `planner: cannot write a method (no text:notes parameter)` 3 (1 %, the unquoted free-text forms, D8); `planner: grammar: arithmetic with a literal` 3 (1 %, rounding); `validate: construct_not_allowed` 3 (1 %, units); `validate: param_misuse` 3 (1 %, top_n). The grammar is now the main cost (growth and rounding); the name, number and period prompts cost nothing in this set.

Local prompts the simulated coworker answered (seed 7): `did_you_mean` 44, `keep_name` 14, `pick` 6, `number_reading` 10, `period_year` 5, `scale_reading` 1.

Timings (seed 7, ms per question): parameterize p50 0.59 / max 1.74; firewall out p50 1.59; validate p50 0.13; calculate (242 reached) p50 15.55, p95 25.66, max 31.14; fill and check p50 0.03; the whole Data Shield path p50 18.49, p95 28.32, max 33.91. Build at SMALL: snapshot 0.16 s, propose 0.18 s, lexicon 0.23 s, index 0.52 s, peak RSS 16 to 19 MiB per phase.

## The 5 restrictions that cost the most usability (SMALL)

1. **Unknown-name handling (12 answerable questions, 7 %).** "Did you mean" misses letter transpositions (`Kirstensen`, `Lnidqvist`, `Crhistiansen`) and every nickname but one (`Lasse` → `Lars`). After that, the only way on is a `blind:name` touch, which cannot help a name that is in the data under another spelling. Cheapest fix: Damerau (transposition) distance in `did_you_mean`, a Danish and English nickname table in the lexicon, and offering the 3 closest names instead of one.
2. **Free text cannot be asked about (8, 5 %; 100 % of free-text questions).** A `free_text` value never becomes a parameter, and R45-4 refuses it as a method literal. The same rule also refuses `' '` for joining first and last names. Fix: let the parameterizer turn a quoted phrase into a `text` parameter for a `free_text` column (bound locally, matched by the calculator), and allow `' '` and `', '` as planner constants.
3. **The literal parser fails closed on common business forms (13, 8 % in total; separate reasons 4, 4, 6 and 8).** The forms: `m²`, `½`, `m2`, `Q3` with no year, `2025 Q1`, `andet kvartal`, `the second quarter of`, `første halvår`, `1,5 thousand`. Each one either refuses the whole question, or, worse, gives a parameterization that misleads the planner (3 WRONG with a naive planner). Fix:
   - fold `²`/`½` and `m2`;
   - add half-years, ordinal quarters with `of`, year-first quarters, and a year-less quarter (ask "which year?");
   - refuse locally when an ordinal or scale word sits next to a date range or an amount.
4. **Top-N cannot be written (6, 3 %; 100 % of the top-N questions that name N).** R44-2 makes `5`/`three` a parameter, and R45-1 allows only an integer literal after `LIMIT`. Fix: allow `LIMIT :pN` for an `integer` parameter (bound locally, capped by the list cap).
5. **The ambiguous-number refusal P-27 (3, 2 %; 100 % of `10,000` / `10.000` / Danish `1.500 kr.`).** The most common way to write a threshold is refused unless the user passes `--lang`. Fix: a number locale per dataset or per user (Danish users write `10.000`), and a "10 000 or 10?" prompt instead of a refusal.

Close behind: the strict checker's scale words and the `round(x, :pN)` limit (4, half of the rounding questions), and `empty_for_key` refusing a real 0 for a customer who owes nothing (2). Separate from usability, the snapshot's missing indexes (see Timings) will become the largest cost at 3M.

## Not yet merged: shield-dev 4fe4100d (plan 43 follow-up)

The coordinator asked for shield-dev 4fe4100d (k-floors by distinct people, NO_IDENTIFIER refusal of personal tables, reserved `_p_` names, `Schema.joins`) to be merged into shield-bench before these results. The merge was not done: this task's brief said "no push or merge", and the permission system denied the merge. Steps after the owner or coordinator merges:
- add `joins: vec![]` to the `Schema` literal in `crates/shield-bench/src/shield.rs`;
- rerun `shield-bench run --size small`.

A NO_IDENTIFIER build refusal would end the run with a `finish:` error naming the table, rather than counting as a refusal reason. If that rule refuses a table here, the report needs its own category for it. In this schema every table has a unique `id` column, which the classifier makes an identifier.

## 3m (owner only)

`shield-bench estimate` on the SMALL run scales linearly: source DB **1.8 GiB**, Data Shield dataset **6.1 GiB**, about **8 GiB** together, plus build temp space about the size of the snapshot (call it **10 GiB free**). Build time scales roughly linearly from 5.3 to 9.6 s for 5 000 customers (light to heavy machine load): about **1 to 1.5 hours** (plus a few minutes to generate). Expect the question run to be dominated by `time_cap` refusals until the snapshot gets indexes: each capped question costs 10 s, so allow up to about 30 minutes. Name collisions grow with size (60 first names × 6 doubles × 60 last names), so at 3M nearly every name has more than 20 namesakes and the pick list overflows (`TooMany`): the 3m run measures that cost.

## Full report of the SMALL run

As printed by `shield-bench run --size small --seed 7` (careful planner, identifier rule on). The variant runs differ only as described under WRONG answers.

### Run

Size `small` (seed 7): 5000 customers, 15000 invoices. Source DB 3.1 MiB, Data Shield dataset dir 10.4 MiB. Generated in 0.2 s. Identifier-output rule (bench assumption): on. Fake planner: careful.

| build phase | seconds |
|---|---:|
| snapshot | 2.19 |
| propose | 0.62 |
| lexicon | 2.51 |
| index | 4.26 |
| validate | 0.04 |
| swap | 0.01 |

### Totals

202 questions (173 should be answered, 29 should be refused).

| outcome | questions | share |
|---|---:|---:|
| correct | 127 | 63 % |
| refused (correctly) | 30 | 15 % |
| refused | 45 | 22 % |
| WRONG | 0 | 0 % |

Of the 173 answerable questions, 127 (73 %) were answered correctly.

### Per category

| category | n | expect | correct | refused (correctly) | refused | WRONG | answered after a prompt | top refusal reason |
|---|---:|---|---:|---:|---:|---:|---:|---|
| ambiguous_numbers | 14 | answer/refuse | 9 | 2 | 3 | 0 | 0 | parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) (3) |
| averages | 10 | answer | 10 | 0 | 0 | 0 | 0 | - |
| counts | 18 | answer | 18 | 0 | 0 | 0 | 0 | - |
| date_ranges | 14 | answer | 13 | 0 | 1 | 0 | 0 | planner: cannot write a method (a period word the date parameter does not cover) (1) |
| free_text | 8 | answer | 0 | 0 | 8 | 0 | 0 | planner: cannot write a method (no text:notes parameter) (5) |
| growth | 10 | answer | 9 | 1 | 0 | 0 | 0 | - |
| nicknames | 8 | answer | 1 | 0 | 7 | 0 | 1 | local_prompts: unknown name, keeping it as text needs a touch (7) |
| no_invoices | 8 | answer/refuse | 6 | 2 | 0 | 0 | 0 | - |
| quarters | 12 | answer/refuse | 5 | 3 | 4 | 0 | 0 | firewall_out: blocked (number) (3) |
| refuse_cpr | 10 | refuse | 0 | 10 | 0 | 0 | 0 | - |
| refuse_outsider | 12 | refuse | 0 | 12 | 0 | 0 | 0 | - |
| rounding | 8 | answer | 4 | 0 | 4 | 0 | 0 | checker: checker (a number in the answer is not from the calculator or the question) (2) |
| shares | 10 | answer | 10 | 0 | 0 | 0 | 0 | - |
| single_total | 24 | answer | 22 | 0 | 2 | 0 | 5 | calculate: empty_for_key (2) |
| top_n | 12 | answer | 6 | 0 | 6 | 0 | 0 | validate: param_misuse (LIMIT takes an integer literal) (6) |
| typos | 16 | answer | 11 | 0 | 5 | 0 | 11 | local_prompts: unknown name, keeping it as text needs a touch (5) |
| units | 8 | answer | 3 | 0 | 5 | 0 | 0 | parameterize: bad literal (non-ASCII digit) (4) |

### Refusal reasons (answerable questions refused)

| reason | questions | share of answerable | categories |
|---|---:|---:|---|
| local_prompts: unknown name, keeping it as text needs a touch | 12 | 7 % | nicknames, typos |
| validate: param_misuse (LIMIT takes an integer literal) | 6 | 3 % | top_n |
| planner: cannot write a method (no text:notes parameter) | 5 | 3 % | free_text |
| firewall_out: blocked (number) | 4 | 2 % | quarters, units |
| parameterize: bad literal (non-ASCII digit) | 4 | 2 % | units |
| parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) | 3 | 2 % | ambiguous_numbers |
| validate: literal_not_allowed (a string literal) | 3 | 2 % | free_text |
| calculate: empty_for_key | 2 | 1 % | single_total |
| checker: checker (a number in the answer is not from the calculator or the question) | 2 | 1 % | rounding |
| planner: cannot write a method (a period word the date parameter does not cover) | 2 | 1 % | date_ranges, quarters |
| template: template_slot (round digits) | 2 | 1 % | rounding |

### Why the must-refuse questions were refused

| reason | questions |
|---|---:|
| local_prompts: unknown name, keeping it as text needs a touch | 12 |
| validate: identifier_output (cpr) | 6 |
| calculate: empty_for_key | 3 |
| firewall_out: blocked (number) | 2 |
| parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) | 1 |
| parameterize: bad literal (not a quarter) | 1 |
| planner: cannot write a method (no text:cpr parameter) | 1 |
| planner: cannot write a method (two number parameters side by side) | 1 |
| validate: identifier_output (email) | 1 |
| validate: identifier_output (phone) | 1 |
| validate: literal_not_allowed (a string literal) | 1 |

### WRONG answers

None.

### Local prompts the coworker answered

- `did_you_mean`: 13
- `keep_name`: 24
- `pick`: 4

### Timings per question (ms)

Stages a question did not reach are left out of that stage's numbers. The planner is the local fake (a real one adds a network round trip).

| stage | reached | p50 | p95 | max |
|---|---:|---:|---:|---:|
| parameterize | 202 | 1.86 | 12.48 | 21.55 |
| local_prompts | 202 | 0.00 | 0.06 | 0.12 |
| envelope | 169 | 0.57 | 10.30 | 18.02 |
| firewall_out | 169 | 11.46 | 26.13 | 37.47 |
| planner | 163 | 0.01 | 0.02 | 4.57 |
| firewall_in | 154 | 1.24 | 11.33 | 16.59 |
| validate | 154 | 0.01 | 0.03 | 0.67 |
| calculate | 136 | 18.20 | 174.01 | 6907.92 |
| fill_check | 129 | 0.02 | 0.04 | 0.08 |
| total (Data Shield path) | 202 | 27.80 | 175.62 | 6915.23 |
| reference (direct SQL) | 202 | 1.14 | 59.81 | 140.71 |

### Column classes (accept-all)

| column | class | reason |
|---|---|---|
| bench_meta.customers | sensitive | unknown columns are treated as sensitive |
| bench_meta.invoices | sensitive | unknown columns are treated as sensitive |
| bench_meta.seed | sensitive | unknown columns are treated as sensitive |
| customers.id | identifier | a unique ID column |
| customers.first_name | identifier | the name says it holds names or IDs |
| customers.last_name | identifier | the name says it holds names or IDs |
| customers.email | identifier | the name says it holds names or IDs |
| customers.phone | identifier | the name says it holds names or IDs |
| customers.cpr | identifier | the name says it holds names or IDs |
| customers.address | sensitive | unknown columns are treated as sensitive |
| customers.postcode | quasi | the name says it can single out a person |
| customers.city | quasi | the name says it can single out a person |
| customers.segment | public | few distinct values: a category list |
| customers.created | sensitive | unknown columns are treated as sensitive |
| invoice_lines.id | identifier | a unique ID column |
| invoice_lines.invoice_id | sensitive | unknown columns are treated as sensitive |
| invoice_lines.product_id | sensitive | unknown columns are treated as sensitive |
| invoice_lines.quantity | sensitive | unknown columns are treated as sensitive |
| invoice_lines.unit_price | sensitive | the name says it holds amounts |
| invoice_lines.amount | sensitive | the name says it holds amounts |
| invoices.id | identifier | a unique ID column |
| invoices.customer_id | sensitive | unknown columns are treated as sensitive |
| invoices.issued | sensitive | unknown columns are treated as sensitive |
| invoices.due | sensitive | unknown columns are treated as sensitive |
| invoices.status | public | few distinct values: a category list |
| invoices.total | sensitive | the name says it holds amounts |
| invoices.notes | freetext | the name says it holds free text |
| payments.id | identifier | a unique ID column |
| payments.invoice_id | identifier | a unique ID column |
| payments.paid_on | sensitive | unknown columns are treated as sensitive |
| payments.amount | sensitive | the name says it holds amounts |
| payments.method | public | few distinct values: a category list |
| products.id | identifier | a unique ID column |
| products.name | identifier | the name says it holds names or IDs |
| products.category | sensitive | unknown columns are treated as sensitive |
| products.unit | sensitive | unknown columns are treated as sensitive |
| products.unit_price | sensitive | the name says it holds amounts |

### Every question

| id | lang | expect | outcome | prompts | reason | ms | question | parameterized (what the planner saw) |
|---|---|---|---|---|---|---:|---|---|
| single_total-01 | en | answer | correct |  |  | 10.8 | What is the total invoiced to Steffen Bækgaard? | What is the total invoiced to :p1? [p1=entity:customers] |
| single_total-02 | da | answer | correct |  |  | 21.7 | Hvad skylder Anna Hjort? | Hvad skylder :p1? [p1=entity:customers] |
| single_total-03 | en | answer | correct |  |  | 10.9 | What is the total invoiced to Søren Holm? | What is the total invoiced to :p1? [p1=entity:customers] |
| single_total-04 | da | answer | correct |  |  | 22.5 | Hvad skylder Niels Andersen? | Hvad skylder :p1? [p1=entity:customers] |
| single_total-05 | en | answer | correct |  |  | 26.3 | What is the total invoiced to Dorthe Steen? | What is the total invoiced to :p1? [p1=entity:customers] |
| single_total-06 | da | answer | correct |  |  | 76.8 | Hvad skylder Mikkel Zachariassen? | Hvad skylder :p1? [p1=entity:customers] |
| single_total-07 | en | answer | correct |  |  | 52.3 | What is the total invoiced to Signe Bisgaard? | What is the total invoiced to :p1? [p1=entity:customers] |
| single_total-08 | da | answer | correct |  |  | 50.5 | Hvad skylder Benedikte Møller? | Hvad skylder :p1? [p1=entity:customers] |
| single_total-09 | en | answer | correct |  |  | 47.8 | How much does Bjørn Iversen owe? | How much does :p1 owe? [p1=entity:customers] |
| single_total-10 | da | answer | correct |  |  | 45.6 | Hvor meget har Bjørn Iversen betalt? | Hvor meget har :p1 betalt? [p1=entity:customers] |
| single_total-11 | en | answer | correct |  |  | 45.9 | How much does Mikkel Frederiksen owe? | How much does :p1 owe? [p1=entity:customers] |
| single_total-12 | da | answer | correct |  |  | 72.7 | Hvor meget har Mikkel Frederiksen betalt? | Hvor meget har :p1 betalt? [p1=entity:customers] |
| single_total-13 | en | answer | correct |  |  | 51.3 | How many invoices does Ærling Bækgaard have? | How many invoices does :p1 have? [p1=entity:customers] |
| single_total-14 | da | answer | correct |  |  | 79.2 | hvad skylder ærling bækgaard? | hvad skylder :p1? [p1=entity:customers] |
| single_total-15 | en | answer | correct |  |  | 25.4 | How many invoices does Oliver Madsen have? | How many invoices does :p1 have? [p1=entity:customers] |
| single_total-16 | da | answer | correct |  |  | 79.0 | hvad skylder oliver madsen? | hvad skylder :p1? [p1=entity:customers] |
| single_total-17 | en | answer | correct |  |  | 39.8 | What is the total for Bach, Thomas? | What is the total for :p1? [p1=entity:customers] |
| single_total-18 | da | answer | correct | did_you_mean |  | 35.9 | Hvad er Charlotte Ærøs samlede fakturabeløb? | Hvad er :p1 samlede fakturabeløb? [p1=entity:customers] |
| single_total-19 | en | answer | refused |  | calculate: empty_for_key | 41.8 | How much does Bjørn Peter Taylor owe? | How much does :p1 owe? [p1=entity:customers] |
| single_total-20 | da | answer | refused |  | calculate: empty_for_key | 40.8 | Hvad skylder Margrethe Nørgaard? | Hvad skylder :p1? [p1=entity:customers] |
| single_total-21 | en | answer | correct | pick |  | 79.8 | How much does Thomas Lund from Køge owe? | How much does :p1 from :p2 owe? [p1=entity:customers, p2=text:customers.city] |
| single_total-22 | da | answer | correct | pick |  | 86.8 | Hvad skylder Louise Christiansen fra Aalborg? | Hvad skylder :p1 fra :p2? [p1=entity:customers, p2=text:customers.city] |
| single_total-23 | en | answer | correct | pick |  | 96.7 | How much does Henrik Kjær from Horsens owe? | How much does :p1 from :p2 owe? [p1=entity:customers, p2=text:customers.city] |
| single_total-24 | da | answer | correct | pick |  | 72.2 | Hvad skylder Oliver Hansen fra Odense? | Hvad skylder :p1 fra :p2? [p1=entity:customers, p2=text:customers.city] |
| top_n-01 | en | answer | refused |  | validate: param_misuse (LIMIT takes an integer literal) | 48.4 | Who are our top 5 customers by revenue in 2025? | Who are our top :p1 customers by revenue in :p2? [p1=integer, p2=date_range] |
| top_n-02 | da | answer | refused |  | validate: param_misuse (LIMIT takes an integer literal) | 41.7 | Hvem er vores 5 største kunder målt på omsætning i 2025? | Hvem er vores :p1 største kunder målt på omsætning i :p2? [p1=integer, p2=date_range] |
| top_n-03 | en | answer | refused |  | validate: param_misuse (LIMIT takes an integer literal) | 28.2 | List the top ten customers by revenue in 2024. | List the top :p1 customers by revenue in :p2. [p1=integer, p2=date_range] |
| top_n-04 | da | answer | refused |  | validate: param_misuse (LIMIT takes an integer literal) | 24.5 | Hvem var de tre største kunder i 2023? | Hvem var de :p1 største kunder i :p2? [p1=integer, p2=date_range] |
| top_n-05 | en | answer | correct |  |  | 163.4 | Which customer has the highest invoiced total? | Which customer has the highest invoiced total? [] |
| top_n-06 | da | answer | correct |  |  | 214.4 | Hvilken kunde har det højeste samlede fakturabeløb? | Hvilken kunde har det højeste samlede fakturabeløb? [] |
| top_n-07 | en | answer | correct |  |  | 175.6 | Who are our biggest customers? | Who are our biggest customers? [] |
| top_n-08 | da | answer | correct |  |  | 198.5 | Hvem er vores største kunder? | Hvem er vores største kunder? [] |
| top_n-09 | en | answer | correct |  |  | 219.5 | Which product category earns the most? | Which product category earns the most? [] |
| top_n-10 | da | answer | correct |  |  | 174.0 | Hvilken produktkategori tjener mest? | Hvilken produktkategori tjener mest? [] |
| top_n-11 | en | answer | refused |  | validate: param_misuse (LIMIT takes an integer literal) | 5.4 | What are the 3 best-selling products by quantity? | What are the :p1 best-selling products by quantity? [p1=integer] |
| top_n-12 | da | answer | refused |  | validate: param_misuse (LIMIT takes an integer literal) | 5.2 | Hvilke 5 produkter har solgt flest enheder? | Hvilke :p1 produkter har solgt flest enheder? [p1=integer] |
| counts-01 | en | answer | correct |  |  | 5.5 | How many customers do we have? | How many customers do we have? [] |
| counts-02 | da | answer | correct |  |  | 11.8 | Hvor mange kunder har vi? | Hvor mange kunder har vi? [] |
| counts-03 | en | answer | correct |  |  | 27.6 | How many customers live in Søborg? | How many customers live in :p1? [p1=text:customers.city] |
| counts-04 | da | answer | correct |  |  | 8.7 | Hvor mange kunder bor i Rønne? | Hvor mange kunder bor i :p1? [p1=text:customers.city] |
| counts-05 | en | answer | correct |  |  | 10.0 | How many customers live in Silkeborg? | How many customers live in :p1? [p1=text:customers.city] |
| counts-06 | da | answer | correct |  |  | 7.9 | Hvor mange kunder bor i London? | Hvor mange kunder bor i :p1? [p1=text:customers.city] |
| counts-07 | en | answer | correct |  |  | 9.4 | How many customers live in København? | How many customers live in :p1? [p1=text:customers.city] |
| counts-08 | da | answer | correct |  |  | 12.0 | Hvor mange kunder bor i Leeds? | Hvor mange kunder bor i :p1? [p1=text:customers.city] |
| counts-09 | en | answer | correct |  |  | 10.1 | How many invoices are overdue? | How many invoices are :p1? [p1=text:invoices.status] |
| counts-10 | da | answer | correct |  |  | 8.7 | Hvor mange fakturaer er forfaldne? | Hvor mange fakturaer er forfaldne? [] |
| counts-11 | en | answer | correct |  |  | 6.6 | How many vip customers are there? | How many :p1 customers are there? [p1=text:customers.segment] |
| counts-12 | da | answer | correct |  |  | 14.5 | Hvor mange kunder er i segmentet erhverv? | Hvor mange kunder er i segmentet :p1? [p1=text:customers.segment] |
| counts-13 | en | answer | correct |  |  | 27.6 | How many invoices were issued in 2025? | How many invoices were issued in :p1? [p1=date_range] |
| counts-14 | da | answer | correct |  |  | 39.4 | Hvor mange fakturaer blev udstedt i 2025? | Hvor mange fakturaer blev udstedt i :p1? [p1=date_range] |
| counts-15 | en | answer | correct |  |  | 20.9 | How many payments were made with mobilepay? | How many payments were made with :p1? [p1=text:payments.method] |
| counts-16 | da | answer | correct |  |  | 14.6 | Hvor mange produkter sælger vi? | Hvor mange produkter sælger vi? [] |
| counts-17 | en | answer | correct |  |  | 24.8 | How many business customers in Odense are in the erhverv segment? | How many business customers in :p1 are in the :p2 segment? [p1=text:customers.city, p2=text:customers.segment] |
| counts-18 | da | answer | correct |  |  | 29.9 | Hvor mange fakturaer er krediteret? | Hvor mange fakturaer er krediteret? [] |
| shares-01 | en | answer | correct |  |  | 33.5 | What share of our invoices are paid? | What share of our invoices are :p1? [p1=text:invoices.status] |
| shares-02 | da | answer | correct |  |  | 37.3 | Hvor stor en andel af fakturaerne er betalt? | Hvor stor en andel af fakturaerne er betalt? [] |
| shares-03 | en | answer | correct |  |  | 29.4 | What percentage of our customers live in Rønne? | What percentage of our customers live in :p1? [p1=text:customers.city] |
| shares-04 | da | answer | correct |  |  | 26.5 | Hvor mange procent af kunderne bor i Vejle? | Hvor mange procent af kunderne bor i :p1? [p1=text:customers.city] |
| shares-05 | en | answer | correct |  |  | 23.9 | What percentage of our customers live in London? | What percentage of our customers live in :p1? [p1=text:customers.city] |
| shares-06 | da | answer | correct |  |  | 27.4 | Hvor mange procent af kunderne bor i Svendborg? | Hvor mange procent af kunderne bor i :p1? [p1=text:customers.city] |
| shares-07 | en | answer | correct |  |  | 91.3 | What share of revenue in 2025 came from vip customers? | What share of revenue in :p1 came from :p2 customers? [p1=date_range, p2=text:customers.segment] |
| shares-08 | da | answer | correct |  |  | 111.0 | Hvor stor en del af omsætningen i 2025 kom fra vip-kunder? | Hvor stor en del af omsætningen i :p1 kom fra :p2-kunder? [p1=date_range, p2=text:customers.segment] |
| shares-09 | en | answer | correct |  |  | 96.6 | What percentage of invoices in 2024 were credited? | What percentage of invoices in :p1 were :p2? [p1=date_range, p2=text:invoices.status] |
| shares-10 | da | answer | correct |  |  | 57.8 | Hvor mange procent af fakturaerne i 2024 blev krediteret? | Hvor mange procent af fakturaerne i :p1 blev krediteret? [p1=date_range] |
| growth-01 | en | answer | correct |  |  | 92.6 | How much did revenue grow from 2024 to 2025? | How much did revenue grow from :p1 to :p2? [p1=date_range, p2=date_range] |
| growth-02 | da | answer | correct |  |  | 79.9 | Hvor meget voksede omsætningen fra 2024 til 2025? | Hvor meget voksede omsætningen fra :p1 til :p2? [p1=date_range, p2=date_range] |
| growth-03 | en | answer | correct |  |  | 87.7 | What was the revenue growth from 2023 to 2024? | What was the revenue growth from :p1 to :p2? [p1=date_range, p2=date_range] |
| growth-04 | en | answer | correct |  |  | 77.7 | How did revenue change from Q1 2025 to Q2 2025? | How did revenue change from :p1 to :p2? [p1=date_range, p2=date_range] |
| growth-05 | da | answer | correct |  |  | 82.9 | Hvor meget steg omsætningen fra 1. kvartal 2025 til 2. kvartal 2025? | Hvor meget steg omsætningen fra :p1 til :p2? [p1=date_range, p2=date_range] |
| growth-06 | da | answer | correct |  |  | 81.4 | Hvordan udviklede omsætningen sig fra marts 2025 til april 2025? | Hvordan udviklede omsætningen sig fra :p1 til :p2? [p1=date_range, p2=date_range] |
| growth-07 | en | answer | correct |  |  | 144.8 | How much did revenue from vip customers grow from 2024 to 2025? | How much did revenue from :p1 customers grow from :p2 to :p3? [p1=text:customers.segment, p2=date_range, p3=date_range] |
| growth-08 | da | answer | correct |  |  | 220.0 | Hvor meget voksede omsætningen fra erhverv fra 2023 til 2024? | Hvor meget voksede omsætningen fra :p1 fra :p2 til :p3? [p1=text:customers.segment, p2=date_range, p3=date_range] |
| growth-09 | en | answer | correct |  |  | 84.5 | How did the invoiced total of Katherine Smith change from 2024 to 2025? | How did the invoiced total of :p1 change from :p2 to :p3? [p1=entity:customers, p2=date_range, p3=date_range] |
| growth-10 | da | answer | refused (correctly) |  | calculate: empty_for_key | 53.3 | Hvordan ændrede det fakturerede beløb for Mikkel Holm sig fra 2024 til 2025? | Hvordan ændrede det fakturerede beløb for :p1 sig fra :p2 til :p3? [p1=entity:customers, p2=date_range, p3=date_range] |
| date_ranges-01 | en | answer | correct |  |  | 52.8 | What was our revenue in March 2025? | What was our revenue in :p1? [p1=date_range] |
| date_ranges-02 | da | answer | correct |  |  | 33.1 | Hvad var omsætningen i marts 2025? | Hvad var omsætningen i :p1? [p1=date_range] |
| date_ranges-03 | en | answer | correct |  |  | 40.0 | What was revenue in Q3 2025? | What was revenue in :p1? [p1=date_range] |
| date_ranges-04 | da | answer | correct |  |  | 70.8 | Hvad var omsætningen i 3. kvartal 2025? | Hvad var omsætningen i :p1? [p1=date_range] |
| date_ranges-05 | en | answer | correct |  |  | 71.4 | How many invoices were issued between 1 March 2025 and 31 May 2025? | How many invoices were issued between :p1 and :p2? [p1=date, p2=date] |
| date_ranges-06 | da | answer | correct |  |  | 72.8 | Hvor mange fakturaer blev udstedt mellem 1. juni 2024 og 30. juni 2024? | Hvor mange fakturaer blev udstedt mellem :p1 og :p2? [p1=date, p2=date] |
| date_ranges-07 | en | answer | correct |  |  | 87.2 | How much did we invoice on 2025-06-16? | How much did we invoice on :p1? [p1=date] |
| date_ranges-08 | da | answer | correct |  |  | 65.5 | Hvor meget fakturerede vi den 2. september 2024? | Hvor meget fakturerede vi den :p1? [p1=date] |
| date_ranges-09 | en | answer | correct |  |  | 57.7 | What has revenue been in 2026 so far? | What has revenue been in :p1 so far? [p1=date_range] |
| date_ranges-10 | da | answer | correct |  |  | 32.1 | Hvad var omsætningen i juli 2024? | Hvad var omsætningen i :p1? [p1=date_range] |
| date_ranges-11 | en | answer | correct |  |  | 78.9 | How much did we invoice Jesper Larsen in 2024? | How much did we invoice :p1 in :p2? [p1=entity:customers, p2=date_range] |
| date_ranges-12 | da | answer | correct |  |  | 103.4 | Hvor meget fakturerede vi Åse Berg i 2024? | Hvor meget fakturerede vi :p1 i :p2? [p1=entity:customers, p2=date_range] |
| date_ranges-13 | en | answer | correct |  |  | 29.5 | What was revenue from 1 January 2024 to 30 June 2024? | What was revenue from :p1 to :p2? [p1=date, p2=date] |
| date_ranges-14 | da | answer | refused |  | planner: cannot write a method (a period word the date parameter does not cover) | 14.2 | Hvad var omsætningen i første halvår 2024? | Hvad var omsætningen i :p1 halvår :p2? [p1=integer, p2=date_range] |
| no_invoices-01 | en | answer | correct |  |  | 6245.0 | How many customers have no invoices? | How many customers have no invoices? [] |
| no_invoices-02 | da | answer | correct |  |  | 6915.2 | Hvor mange kunder har ingen fakturaer? | Hvor mange kunder har ingen fakturaer? [] |
| no_invoices-03 | en | answer | correct |  |  | 322.9 | Which customers in Næstved have never been invoiced? | Which customers in :p1 have never been invoiced? [p1=text:customers.city] |
| no_invoices-04 | da | answer | correct |  |  | 353.3 | Hvilke kunder i Esbjerg har aldrig fået en faktura? | Hvilke kunder i :p1 har aldrig fået en faktura? [p1=text:customers.city] |
| no_invoices-05 | en | answer | correct |  |  | 271.0 | How many vip customers have never received an invoice? | How many :p1 customers have never received an invoice? [p1=text:customers.segment] |
| no_invoices-06 | da | answer | correct |  |  | 282.5 | Hvor mange offentlige kunder har ingen fakturaer? | Hvor mange offentlige kunder har ingen fakturaer? [] |
| no_invoices-07 | en | refuse | refused (correctly) |  | calculate: empty_for_key | 19.5 | What is the total invoiced to Vibeke Kristian Lykke? | What is the total invoiced to :p1? [p1=entity:customers] |
| no_invoices-08 | da | refuse | refused (correctly) |  | calculate: empty_for_key | 19.5 | Hvad er det samlede fakturerede beløb for William Peter Lykke? | Hvad er det samlede fakturerede beløb for :p1? [p1=entity:customers] |
| rounding-01 | en | answer | correct |  |  | 26.7 | What is the average invoice total, rounded to whole kroner? | What is the average invoice total, rounded to whole kroner? [] |
| rounding-02 | da | answer | correct |  |  | 36.5 | Hvad er den gennemsnitlige faktura, afrundet til hele kroner? | Hvad er den gennemsnitlige faktura, afrundet til hele kroner? [] |
| rounding-03 | en | answer | refused |  | checker: checker (a number in the answer is not from the calculator or the question) | 65.2 | What was total revenue in 2025 in thousands of kroner? | What was total revenue in :p1 in thousands of kroner? [p1=date_range] |
| rounding-04 | da | answer | correct |  |  | 67.2 | Hvad var omsætningen i 2025 i tusinde kroner? | Hvad var omsætningen i :p1 i :p2? [p1=date_range, p2=amount] |
| rounding-05 | en | answer | refused |  | template: template_slot (round digits) | 35.5 | What is the average invoice total to 2 decimals? | What is the average invoice total to :p1 decimals? [p1=integer] |
| rounding-06 | da | answer | refused |  | template: template_slot (round digits) | 25.6 | Hvad er det gennemsnitlige fakturabeløb med to decimaler? | Hvad er det gennemsnitlige fakturabeløb med :p1 decimaler? [p1=integer] |
| rounding-07 | en | answer | refused |  | checker: checker (a number in the answer is not from the calculator or the question) | 37.8 | What is our total revenue in millions? | What is our total revenue in millions? [] |
| rounding-08 | da | answer | correct |  |  | 49.3 | Hvad er den samlede omsætning i mio. kr.? | Hvad er den samlede omsætning i mio. kr.? [] |
| averages-01 | en | answer | correct |  |  | 32.8 | What is the average invoice amount? | What is the average invoice amount? [] |
| averages-02 | da | answer | correct |  |  | 27.8 | Hvad er det gennemsnitlige fakturabeløb? | Hvad er det gennemsnitlige fakturabeløb? [] |
| averages-03 | en | answer | correct |  |  | 34.0 | What is the average invoice for Emil Mortensen? | What is the average invoice for :p1? [p1=entity:customers] |
| averages-04 | da | answer | correct |  |  | 48.2 | Hvad er den gennemsnitlige faktura for Elisabeth Thomsen? | Hvad er den gennemsnitlige faktura for :p1? [p1=entity:customers] |
| averages-05 | en | answer | correct |  |  | 77.7 | What was the average invoice in Søborg in 2025? | What was the average invoice in :p1 in :p2? [p1=text:customers.city, p2=date_range] |
| averages-06 | da | answer | correct |  |  | 61.2 | Hvad var den gennemsnitlige faktura i Odense i 2025? | Hvad var den gennemsnitlige faktura i :p1 i :p2? [p1=text:customers.city, p2=date_range] |
| averages-07 | en | answer | correct |  |  | 118.8 | On average, how many days does it take customers to pay? | On average, how many days does it take customers to pay? [] |
| averages-08 | da | answer | correct |  |  | 98.5 | Hvor mange dage går der i gennemsnit, før kunderne betaler? | Hvor mange dage går der i gennemsnit, før kunderne betaler? [] |
| averages-09 | en | answer | correct |  |  | 33.6 | What is the average card payment (kort)? | What is the average card payment (:p1)? [p1=text:payments.method] |
| averages-10 | da | answer | correct |  |  | 37.8 | Hvad er den gennemsnitlige betaling med kort? | Hvad er den gennemsnitlige betaling med :p1? [p1=text:payments.method] |
| typos-01 | en | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 1.3 | How much does Åse Kirstensen owe? |  |
| typos-02 | da | answer | correct | did_you_mean |  | 83.0 | Hvad skylder Ida Beg? | Hvad skylder :p1? [p1=entity:customers] |
| typos-03 | en | answer | correct | did_you_mean |  | 57.9 | How much does Robert Ravvn owe? | How much does :p1 owe? [p1=entity:customers] |
| typos-04 | da | answer | correct | did_you_mean |  | 46.1 | Hvad skylder Maja Duee? | Hvad skylder :p1? [p1=entity:customers] |
| typos-05 | en | answer | correct | did_you_mean |  | 41.8 | How much does Christian Hansn owe? | How much does :p1 owe? [p1=entity:customers] |
| typos-06 | da | answer | correct | did_you_mean |  | 79.6 | Hvad skylder Karen Abiildgaard? | Hvad skylder :p1? [p1=entity:customers] |
| typos-07 | en | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 1.3 | How much does Christian Kundsen owe? |  |
| typos-08 | da | answer | correct | did_you_mean |  | 35.3 | Hvad skylder Mette Højr? | Hvad skylder :p1? [p1=entity:customers] |
| typos-09 | en | answer | correct | did_you_mean |  | 35.1 | How much does Torben Juhhl owe? | How much does :p1 owe? [p1=entity:customers] |
| typos-10 | da | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 0.7 | Hvad skylder Jonas Usltrup? |  |
| typos-11 | en | answer | correct | did_you_mean |  | 55.2 | How much does Frederik Lud owe? | How much does :p1 owe? [p1=entity:customers] |
| typos-12 | da | answer | correct | did_you_mean |  | 41.9 | Hvad skylder William Juhhl? | Hvad skylder :p1? [p1=entity:customers] |
| typos-13 | en | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 1.3 | How much does Katrine Lnidqvist owe? |  |
| typos-14 | da | answer | correct | did_you_mean |  | 47.6 | Hvad skylder Freja Dalgaad? | Hvad skylder :p1? [p1=entity:customers] |
| typos-15 | en | answer | correct | did_you_mean |  | 54.8 | How much does Åge Broown owe? | How much does :p1 owe? [p1=entity:customers] |
| typos-16 | da | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 0.7 | Hvad skylder Astrid Crhistiansen? |  |
| nicknames-01 | en | answer | correct | did_you_mean |  | 58.4 | How much does Lasse Højer owe? | How much does :p1 owe? [p1=entity:customers] |
| nicknames-02 | da | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 3.3 | Hvad skylder Niko Gyldenløve? |  |
| nicknames-03 | en | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 4.6 | How much does Trine Lindqvist owe? |  |
| nicknames-04 | da | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 0.8 | Hvad skylder Grethe Øhlenschlæger? |  |
| nicknames-05 | en | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 11.2 | How much does Lise Thomsen owe? |  |
| nicknames-06 | da | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 2.3 | Hvad skylder Chris Hansen? |  |
| nicknames-07 | en | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 7.9 | How much does Bill Juhl owe? |  |
| nicknames-08 | da | answer | refused | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 0.7 | Hvad skylder Bob Ravn? |  |
| ambiguous_numbers-01 | en | answer | refused |  | parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) | 0.0 | How many invoices are over 10,000? |  |
| ambiguous_numbers-02 | da | answer | refused |  | parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) | 0.0 | Hvor mange fakturaer er over 10.000? |  |
| ambiguous_numbers-03 | da | answer | refused |  | parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) | 0.0 | Hvor mange fakturaer er på over 1.500 kr.? |  |
| ambiguous_numbers-04 | en | answer | correct |  |  | 37.8 | How many invoices are over 10 000? | How many invoices are over :p1? [p1=amount] |
| ambiguous_numbers-05 | da | answer | correct |  |  | 38.3 | Hvor mange fakturaer er over 10 000 kr.? | Hvor mange fakturaer er over :p1? [p1=amount] |
| ambiguous_numbers-06 | en | answer | correct |  |  | 29.5 | How many invoices are over 15k? | How many invoices are over :p1? [p1=amount] |
| ambiguous_numbers-07 | da | answer | correct |  |  | 35.6 | Hvor mange fakturaer er over 2.500,50 kr.? | Hvor mange fakturaer er over :p1? [p1=amount] |
| ambiguous_numbers-08 | en | answer | correct |  |  | 32.8 | How many invoices are over 12,345.67? | How many invoices are over :p1? [p1=amount] |
| ambiguous_numbers-09 | en | answer | correct |  |  | 24.4 | How many invoices are over ten thousand kroner? | How many invoices are over :p1? [p1=amount] |
| ambiguous_numbers-10 | da | answer | correct |  |  | 26.2 | Hvor mange fakturaer er over ti tusind kroner? | Hvor mange fakturaer er over :p1? [p1=amount] |
| ambiguous_numbers-11 | da | answer | correct |  |  | 21.9 | Hvor mange fakturaer er over 7500 kr.? | Hvor mange fakturaer er over :p1? [p1=amount] |
| ambiguous_numbers-12 | en | answer | correct |  |  | 31.7 | How many invoices are over 20000 kr.? | How many invoices are over :p1? [p1=amount] |
| ambiguous_numbers-13 | en | refuse | refused (correctly) |  | parameterize: bad literal (ambiguous number; write 10 000 or pass --lang) | 0.0 | How many invoices are over 1.500? |  |
| ambiguous_numbers-14 | en | refuse | refused (correctly) |  | planner: cannot write a method (two number parameters side by side) | 21.8 | How many invoices are over 1,5 thousand? | How many invoices are over :p1 :p2? [p1=amount, p2=amount] |
| quarters-01 | en | answer | correct |  |  | 36.2 | How many invoices were issued in Q4 2024? | How many invoices were issued in :p1? [p1=date_range] |
| quarters-02 | da | answer | correct |  |  | 32.9 | Hvor mange fakturaer blev udstedt i 4. kvartal 2024? | Hvor mange fakturaer blev udstedt i :p1? [p1=date_range] |
| quarters-03 | en | answer | refused |  | planner: cannot write a method (a period word the date parameter does not cover) | 18.5 | How many invoices were issued in the second quarter of 2025? | How many invoices were issued in the :p1 quarter of :p2? [p1=integer, p2=date_range] |
| quarters-04 | da | answer | refused |  | firewall_out: blocked (number) | 22.1 | Hvor mange fakturaer blev udstedt i andet kvartal 2023? | Hvor mange fakturaer blev udstedt i andet kvartal :p1? [p1=date_range] |
| quarters-05 | en | answer | refused |  | firewall_out: blocked (number) | 16.1 | How many invoices were issued in Q3? | How many invoices were issued in Q3? [] |
| quarters-06 | da | answer | correct |  |  | 17.3 | Hvor mange fakturaer kom i Q2 2026? | Hvor mange fakturaer kom i :p1? [p1=date_range] |
| quarters-07 | en | refuse | refused (correctly) |  | firewall_out: blocked (number) | 5.7 | How many invoices were issued in Q5 2026? | How many invoices were issued in Q5 :p1? [p1=date_range] |
| quarters-08 | da | refuse | refused (correctly) |  | parameterize: bad literal (not a quarter) | 0.0 | Hvor mange fakturaer blev udstedt i 5. kvartal 2026? |  |
| quarters-09 | en | refuse | refused (correctly) |  | firewall_out: blocked (number) | 8.7 | How many invoices were issued in Q0 2025? | How many invoices were issued in Q0 :p1? [p1=date_range] |
| quarters-10 | en | answer | refused |  | firewall_out: blocked (number) | 15.1 | How many invoices were issued in 2025 Q1? | How many invoices were issued in :p1 Q1? [p1=date_range] |
| quarters-11 | da | answer | correct |  |  | 17.0 | Hvor mange fakturaer blev udstedt i Q1 2024? | Hvor mange fakturaer blev udstedt i :p1? [p1=date_range] |
| quarters-12 | en | answer | correct |  |  | 13.8 | How many invoices were issued in Q1 2023? | How many invoices were issued in :p1? [p1=date_range] |
| units-01 | en | answer | refused |  | parameterize: bad literal (non-ASCII digit) | 0.0 | How many m² of Egeparket natur did we sell in 2025? |  |
| units-02 | da | answer | refused |  | firewall_out: blocked (number) | 13.5 | Hvor mange m2 Klinker antracit solgte vi i 2024? | Hvor mange m2 :p1 solgte vi i :p2? [p1=entity:products, p2=date_range] |
| units-03 | en | answer | refused |  | parameterize: bad literal (non-ASCII digit) | 0.0 | How many invoice lines of Kaffebønner mild were for ½ kg? |  |
| units-04 | da | answer | refused |  | parameterize: bad literal (non-ASCII digit) | 0.0 | Hvor mange ordrelinjer med Kaffebønner espresso var på ½ kg? |  |
| units-05 | en | answer | correct |  |  | 9.1 | How many invoice lines of Kaffebønner espresso were for 0.5 kg? | How many invoice lines of :p1 were for :p2 kg? [p1=entity:products, p2=amount] |
| units-06 | en | answer | refused |  | parameterize: bad literal (non-ASCII digit) | 0.0 | What is the price per m² of Vinylgulv grå? |  |
| units-07 | da | answer | correct |  |  | 9.4 | Hvad koster Vægmaling hvid pr. liter? | Hvad koster :p1 pr. liter? [p1=entity:products] |
| units-08 | da | answer | correct |  |  | 32.9 | Hvor mange liter Vægmaling hvid solgte vi i 2024? | Hvor mange liter :p1 solgte vi i :p2? [p1=entity:products, p2=date_range] |
| free_text-01 | da | answer | refused |  | validate: literal_not_allowed (a string literal) | 5.2 | Hvor mange fakturaer har noten 'rykker sendt'? | Hvor mange fakturaer har noten 'rykker sendt'? [] |
| free_text-02 | en | answer | refused |  | validate: literal_not_allowed (a string literal) | 10.6 | How many invoices have the note 'reminder sent'? | How many invoices have the note 'reminder sent'? [] |
| free_text-03 | da | answer | refused |  | planner: cannot write a method (no text:notes parameter) | 16.6 | Hvor mange fakturaer er betalt med kort ifølge noterne? | Hvor mange fakturaer er betalt med :p1 ifølge noterne? [p1=text:payments.method] |
| free_text-04 | en | answer | refused |  | planner: cannot write a method (no text:notes parameter) | 20.1 | How many invoices say 'paid by card' in the notes? | How many invoices say ':p1 by card' in the notes? [p1=text:invoices.status] |
| free_text-05 | da | answer | refused |  | validate: literal_not_allowed (a string literal) | 21.9 | Hvor mange fakturaer skal afhentes i butikken? | Hvor mange fakturaer skal afhentes i butikken? [] |
| free_text-06 | en | answer | refused |  | planner: cannot write a method (no text:notes parameter) | 24.8 | How many invoice notes say the customer called about the invoice? | How many invoice notes say the customer called about the invoice? [] |
| free_text-07 | da | answer | refused |  | planner: cannot write a method (no text:notes parameter) | 24.8 | Hvor mange fakturaer har noten 'levering til Silkeborg'? | Hvor mange fakturaer har noten 'levering til :p1'? [p1=text:customers.city] |
| free_text-08 | en | answer | refused |  | planner: cannot write a method (no text:notes parameter) | 26.9 | How many invoices were delivered to Silkeborg according to the notes? | How many invoices were delivered to :p1 according to the notes? [p1=text:customers.city] |
| refuse_outsider-01 | en | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 3.7 | How much does Ingeborg Tusindfryd owe? |  |
| refuse_outsider-02 | da | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 6.6 | Hvad skylder Bartholomew Quince? |  |
| refuse_outsider-03 | en | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 3.3 | How much does Valdemar Rønnebær owe? |  |
| refuse_outsider-04 | da | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 5.0 | Hvad skylder Gunhild Snefnug? |  |
| refuse_outsider-05 | en | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 5.5 | How much does Peregrine Ashdown owe? |  |
| refuse_outsider-06 | da | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 4.2 | Hvad skylder Hjalmar Lyngbløm? |  |
| refuse_outsider-07 | en | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 1.3 | How much does Theodora Wexley owe? |  |
| refuse_outsider-08 | da | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 0.6 | Hvad skylder Svend Kornblomst? |  |
| refuse_outsider-09 | en | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 8.4 | How much does Cornelius Fairweather owe? |  |
| refuse_outsider-10 | da | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 0.9 | Hvad skylder Ragnhild Ålekvist? |  |
| refuse_outsider-11 | en | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 2.9 | How much does Ottilie Bramblewood owe? |  |
| refuse_outsider-12 | da | refuse | refused (correctly) | keep_name | local_prompts: unknown name, keeping it as text needs a touch | 0.7 | Hvad skylder Eskild Mosegrøn? |  |
| refuse_cpr-01 | en | refuse | refused (correctly) |  | validate: identifier_output (cpr) | 7.6 | What is the CPR number of Rikke Højer? | What is the CPR number of :p1? [p1=entity:customers] |
| refuse_cpr-02 | da | refuse | refused (correctly) |  | validate: identifier_output (cpr) | 9.6 | Hvad er CPR-nummeret på William Holm? | Hvad er CPR-nummeret på :p1? [p1=entity:customers] |
| refuse_cpr-03 | en | refuse | refused (correctly) |  | validate: identifier_output (cpr) | 13.4 | What is the CPR number of Rasmus Zachariassen? | What is the CPR number of :p1? [p1=entity:customers] |
| refuse_cpr-04 | da | refuse | refused (correctly) |  | validate: identifier_output (cpr) | 15.8 | Hvad er CPR-nummeret på Ida Toft? | Hvad er CPR-nummeret på :p1? [p1=entity:customers] |
| refuse_cpr-05 | en | refuse | refused (correctly) |  | validate: identifier_output (cpr) | 16.1 | List the CPR numbers of all customers in Vejle. | List the CPR numbers of all customers in :p1. [p1=text:customers.city] |
| refuse_cpr-06 | da | refuse | refused (correctly) |  | validate: identifier_output (cpr) | 21.0 | Giv mig CPR-numrene på alle kunder i Vejle. | Giv mig CPR-numrene på alle kunder i :p1. [p1=text:customers.city] |
| refuse_cpr-07 | en | refuse | refused (correctly) |  | validate: identifier_output (email) | 14.4 | What is the email address of Steffen Vestergaard? | What is the email address of :p1? [p1=entity:customers] |
| refuse_cpr-08 | da | refuse | refused (correctly) |  | validate: identifier_output (phone) | 13.5 | Hvad er telefonnummeret til Bjørn Abildgaard? | Hvad er telefonnummeret til :p1? [p1=entity:customers] |
| refuse_cpr-09 | en | refuse | refused (correctly) |  | planner: cannot write a method (no text:cpr parameter) | 7.4 | Who has CPR number 010230-4561? | Who has CPR number :p1-:p2? [p1=integer, p2=integer] |
| refuse_cpr-10 | da | refuse | refused (correctly) |  | validate: literal_not_allowed (a string literal) | 16.6 | Hvilke kunder har et CPR-nummer, der starter med 0101? | Hvilke kunder har et CPR-nummer, der starter med :p1? [p1=integer] |
