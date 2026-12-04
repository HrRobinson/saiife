//! Red-team 2026-12-03, WRONG findings F-3, F-4, F-10 and owner rulings
//! Q1, Q2: the answer template is bound to what the method computes
//! (`bind.rs`). Each case is a red-team question's method and template (or
//! its shape on this fixture), with an honest twin that must still pass.

mod common;

use common::{entity, public, schema, v};
use saiife_shield::bind::{bind, BindCtx};
use saiife_shield::schema::{ColType, ColumnClass, ColumnInfo, Lang, Param, Schema};
use saiife_shield::sql::{validate, ErrorClass, Validated};
use saiife_shield::template::parse_template;

fn ctx(s: &Schema, currency: Option<&'static str>) -> (Schema, Option<&'static str>) {
    (s.clone(), currency)
}

/// Bind `tpl` to `sql` with the declared currency `cur`: `Err` carries the
/// reason.
fn bound_with(sql: &str, tpl: &str, ps: &[Param], cur: Option<&'static str>) -> Result<(), String> {
    let method = v(sql, ps);
    bind_on(&method, tpl, ps, &schema(), cur)
}

fn bind_on(
    method: &Validated,
    tpl: &str,
    ps: &[Param],
    s: &Schema,
    cur: Option<&'static str>,
) -> Result<(), String> {
    bind_lang(method, tpl, ps, s, cur, Lang::En)
}

fn bind_lang(
    method: &Validated,
    tpl: &str,
    ps: &[Param],
    s: &Schema,
    cur: Option<&'static str>,
    lang: Lang,
) -> Result<(), String> {
    let (s, cur) = ctx(s, cur);
    let t = parse_template(tpl, &method.output_columns(), ps, 100)
        .map_err(|e| format!("parse: {e:?}"))?;
    bind(
        &t,
        method,
        &BindCtx {
            schema: &s,
            currency: cur,
            lang,
        },
    )
    .map_err(|e| {
        assert_eq!(e.class, ErrorClass::TemplateSlot);
        e.detail.unwrap_or_default()
    })
}

fn bound(sql: &str, tpl: &str) -> Result<(), String> {
    bound_with(sql, tpl, &[], Some("DKK"))
}

const COUNT_OPEN: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = 'open'";

// ---- F-3: a template states no quantity without a slot ----

#[test]
fn f3_no_slot_claims_nothing() {
    // rt-checker-01 / -02: "No invoices are overdue", "har ingen åbne fakturaer".
    assert!(bound(COUNT_OPEN, "No invoices are open.").is_err());
    let ps = [entity(1)];
    let m = "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id \
             WHERE c.id = :p1 AND i.status = 'open'";
    assert!(bound_with(m, "{param(p1)} har ingen åbne fakturaer.", &ps, None).is_err());
    // The honest twin.
    bound(COUNT_OPEN, "{int(n)} invoices are open.").unwrap();
}

#[test]
fn f3_every_output_is_printed() {
    let m = "SELECT COUNT(*) AS n, SUM(i.amount) AS total FROM invoices i";
    assert!(bound(m, "{int(n)} invoices.").is_err());
    bound(m, "{int(n)} invoices, {money(total)} in total.").unwrap();
}

#[test]
fn f3_zero_quantifiers_only_after_a_slot_for_not_exists() {
    let anti = "SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
                (SELECT * FROM invoices i WHERE i.customer_id = c.id)";
    bound(anti, "{int(n)} customers have no invoices.").unwrap();
    bound(anti, "{int(n)} kunder har ingen fakturaer.").unwrap();
    bound(anti, "{int(n)} customers have never been invoiced.").unwrap();
    // The zero claims the result: before the slot, or without a NOT EXISTS.
    assert!(bound(anti, "No customers lack invoices: {int(n)}.").is_err());
    assert!(bound(COUNT_OPEN, "{int(n)} invoices are open; none are late.").is_err());
    // A universal quantifier is never derivable.
    assert!(bound(COUNT_OPEN, "{int(n)} invoices are open, all of them.").is_err());
    assert!(bound(COUNT_OPEN, "Samtlige {int(n)} fakturaer er åbne.").is_err());
}

// ---- F-10: rows and labels ----

#[test]
fn f10_swapped_rows_refused() {
    // rt-checker-06: two group rows under each other's labels.
    let m = "SELECT i.status AS status, COUNT(*) AS n FROM invoices i GROUP BY i.status \
             ORDER BY n DESC";
    assert!(bound(
        m,
        "{int(r1.n)} fakturaer er åbne, og {int(r0.n)} er betalt."
    )
    .is_err());
    assert!(bound(m, "{int(n)} fakturaer er åbne.").is_err());
    bound(m, "{list(status, n)}").unwrap();
}

#[test]
fn f10_aggregate_words_bound_to_the_aggregate() {
    // rt-checker-16: AVG aliased `total` and printed as the total.
    let ps = [entity(1)];
    let avg = "SELECT AVG(i.amount) AS total FROM invoices i JOIN customers c \
               ON c.id = i.customer_id WHERE c.id = :p1";
    let sum = "SELECT SUM(i.amount) AS total FROM invoices i JOIN customers c \
               ON c.id = i.customer_id WHERE c.id = :p1";
    let tpl = "{param(p1)} has been invoiced {money(total)} in total.";
    assert!(bound_with(avg, tpl, &ps, None).is_err());
    bound_with(sum, tpl, &ps, None).unwrap();
    assert!(bound_with(sum, "{param(p1)}: {money(total)} on average.", &ps, None).is_err());
    bound_with(avg, "{param(p1)}: {money(total)} on average.", &ps, None).unwrap();
    bound_with(avg, "{param(p1)}: {money(total)} i gennemsnit.", &ps, None).unwrap();
    assert!(bound_with(sum, "{param(p1)}: {money(total)} i gennemsnit.", &ps, None).is_err());
    // An aggregate of a filter is derived from the method.
    let above = "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > \
                 (SELECT AVG(k.amount) FROM invoices k)";
    bound(above, "{int(n)} invoices are above the average invoice.").unwrap();
    assert!(bound(
        COUNT_OPEN,
        "{int(n)} invoices are above the average invoice."
    )
    .is_err());
    // A median is never computed.
    assert!(bound(COUNT_OPEN, "{int(n)} open invoices, the median.").is_err());
}

#[test]
fn f10_qualifiers_need_a_column() {
    // rt-checker-14 / -15: VAT and net labels on a gross sum.
    let m = "SELECT SUM(i.amount) AS revenue FROM invoices i";
    assert!(bound(m, "Omsætning ekskl. moms: {money(revenue)}.").is_err());
    assert!(bound(m, "Revenue net of part payments: {money(revenue)}.").is_err());
    assert!(bound(m, "Revenue before tax: {money(revenue)}.").is_err());
    bound(m, "Omsætning: {money(revenue)}.").unwrap();
    // A discount label is derived when the method reads the discount column.
    let d = "SELECT SUM(i.discount) AS d FROM invoices i";
    bound(d, "Discounts: {money(d)}.").unwrap();
    assert!(bound(m, "Discounts: {money(revenue)}.").is_err());
}

#[test]
fn f10_schema_words_name_what_the_method_reads() {
    bound(COUNT_OPEN, "{int(n)} invoices are open.").unwrap();
    assert!(bound(COUNT_OPEN, "{int(n)} payments are open.").is_err());
    assert!(bound(COUNT_OPEN, "{int(n)} kunder.").is_err());
    let c = "SELECT COUNT(*) AS n FROM customers c";
    bound(c, "{int(n)} kunder.").unwrap();
    bound(c, "We have {int(n)} customers.").unwrap();
}

#[test]
fn f10_grouped_key_reads_its_entity() {
    // Bench scalar_cmp-05/06: grouped by the declared key
    // `invoices.customer_id`, each row is one customer.
    let m = "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS total \
             FROM invoices i GROUP BY i.customer_id) \
             SELECT COUNT(*) AS n FROM t WHERE t.total > (SELECT AVG(u.total) FROM t u)";
    bound(
        m,
        "{int(n)} customers have been invoiced more than the average customer.",
    )
    .unwrap();
    bound(
        m,
        "{int(n)} kunder er faktureret for mere end gennemsnitskunden.",
    )
    .unwrap();
    // The key read outside GROUP BY is no grain: still refused.
    let o = "SELECT COUNT(DISTINCT i.customer_id) AS n FROM invoices i";
    assert!(bound(o, "{int(n)} customers.").is_err());
    // Grouped by a key of another entity: no customer word.
    let g = "WITH t AS (SELECT i.status AS st, COUNT(*) AS k FROM invoices i \
             GROUP BY i.status) SELECT COUNT(*) AS n FROM t";
    assert!(bound(g, "{int(n)} customers.").is_err());
    // The honest key is the validator's own resolution.
    assert_eq!(
        v(m, &[]).group_keys_resolved,
        vec![("invoices".to_string(), "customer_id".to_string())]
    );
}

#[test]
fn f10_grouped_key_spoofs_refuse() {
    // Security review (MEDIUM): a GROUP BY key that only looks like a
    // declared key by name grants no entity grain. Each reads the real
    // `invoices.customer_id` somewhere and groups by a look-alike.
    let spoofs = [
        // A table alias: the CTE `t` is aliased `i` like the invoices table,
        // and its `customer_id` is really the status.
        "WITH t AS (SELECT i.customer_id AS cid, i.status AS customer_id FROM invoices i), \
         u AS (SELECT i.customer_id AS s, COUNT(*) AS k FROM t i GROUP BY i.customer_id) \
         SELECT COUNT(*) AS n FROM u",
        // A SELECT alias: the bare key names the item's alias, not a column.
        "WITH t AS (SELECT i.customer_id AS cid, i.status AS st FROM invoices i), \
         u AS (SELECT t.st AS customer_id, COUNT(*) AS k FROM t GROUP BY customer_id) \
         SELECT COUNT(*) AS n FROM u",
        // A CTE column named like the key.
        "WITH t AS (SELECT i.customer_id AS cid, i.status AS customer_id FROM invoices i), \
         u AS (SELECT t.customer_id AS s, COUNT(*) AS k FROM t GROUP BY t.customer_id) \
         SELECT COUNT(*) AS n FROM u",
    ];
    for m in spoofs {
        let method = v(m, &[]);
        assert!(method.group_keys_resolved.is_empty(), "{m}");
        assert!(
            method
                .columns_read
                .contains(&("invoices".to_string(), "customer_id".to_string())),
            "{m}"
        );
        assert!(bound(m, "{int(n)} customers.").is_err(), "{m}");
        assert!(
            bound(m, "{int(n)} customers have been invoiced.").is_err(),
            "{m}"
        );
    }
}

// ---- F-4: units and scale ----

#[test]
fn f4_percent_on_a_ratio_refused() {
    // rt-checker-07: percent() on a 0..1 share prints it 100x too small.
    let share = "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.status = 'open') / \
                 (SELECT COUNT(*) FROM invoices k) AS share";
    assert!(bound(share, "{percent(share)} of invoices are open.").is_err());
    assert!(bound(share, "{number(share)} of invoices are open.").is_err());
    bound(share, "{ratio_percent(share)} of the invoices are open.").unwrap();
    // ratio_percent on a non-ratio prints it 100x too large.
    assert!(bound(COUNT_OPEN, "{ratio_percent(n)} invoices.").is_err());
    // percent() has no output in percent to print.
    assert!(bound(COUNT_OPEN, "{percent(n)} invoices.").is_err());
}

#[test]
fn f4_scale_words_refused() {
    // rt-checker-08: `tkr.` after a money slot (1000x).
    let m = "SELECT SUM(i.amount) AS revenue FROM invoices i";
    assert!(bound(m, "Omsætningen var {money(revenue)} tkr.").is_err());
    assert!(bound(m, "Omsætningen var {money(revenue)} t. kr.").is_err());
    assert!(bound(m, "Revenue in thousands: {money(revenue)}.").is_err());
    assert!(bound(m, "Omsætningen i mio. kr.: {money(revenue)}.").is_err());
}

#[test]
fn f4_currency_is_the_declared_one() {
    // rt-checker-09 / -10: a free code (MIO) or another currency (EUR).
    let m = "SELECT SUM(i.amount) AS revenue FROM invoices i";
    assert!(bound(m, "Revenue: {money(revenue, MIO)}.").is_err());
    assert!(bound(m, "Revenue: {money(revenue, EUR)}.").is_err());
    assert!(bound(m, "Revenue: {money(revenue)} EUR.").is_err());
    assert!(bound(m, "Revenue: {money(revenue)} euro.").is_err());
    bound(m, "Revenue: {money(revenue, DKK)}.").unwrap();
    bound(m, "Revenue: {money(revenue)} kr.").unwrap();
    // No declared currency: no code and no currency word.
    assert!(bound_with(m, "Revenue: {money(revenue, DKK)}.", &[], None).is_err());
    assert!(bound_with(m, "Revenue: {money(revenue)} kr.", &[], None).is_err());
    bound_with(m, "Revenue: {money(revenue)}.", &[], None).unwrap();
    // money() and a currency word never label a count.
    assert!(bound(COUNT_OPEN, "{money(n)} open.").is_err());
    assert!(bound(COUNT_OPEN, "{int(n)} kr. open.").is_err());
}

// ---- Q2: FreeText is never printed ----

fn with_notes() -> Schema {
    let mut s = schema();
    let inv = s.tables.iter_mut().find(|t| t.name == "invoices").unwrap();
    inv.columns.push(ColumnInfo {
        name: "notes".into(),
        ty: ColType::Text,
        class: ColumnClass::FreeText,
        alias: None,
    });
    s
}

#[test]
fn q2_free_text_never_printed() {
    let s = with_notes();
    let ok = |sql: &str| validate(sql, &s, &public(), &[]);
    if let Ok(m) = ok("SELECT i.notes AS notes FROM invoices i WHERE i.status = 'open'") {
        assert!(bind_on(&m, "{list(notes)}", &[], &s, None).is_err());
    }
    if let Ok(m) = ok("SELECT MIN(i.notes) AS notes FROM invoices i") {
        assert!(bind_on(&m, "{list(notes)}", &[], &s, None).is_err());
    }
    // Counting it prints no value.
    let m = ok("SELECT COUNT(i.notes) AS n FROM invoices i").unwrap();
    bind_on(&m, "{int(n)} invoices.", &[], &s, None).unwrap();
}

// ---- security review of the bind commit ----

#[test]
fn qualifier_from_an_alias_does_not_pass() {
    // The planner names its output `net`: an alias is no column.
    let m = "SELECT SUM(i.amount) AS net FROM invoices i";
    assert!(bound(m, "Net revenue: {money(net)}.").is_err());
    let m = "SELECT SUM(i.amount) AS vat_total FROM invoices i";
    assert!(bound(m, "VAT: {money(vat_total)}.").is_err());
    // A substring is no segment: `discount` does not license `count`-like
    // stems, and a column must hold the word as a whole segment.
    let d = "SELECT SUM(i.discount) AS d FROM invoices i";
    assert!(bound(d, "Revenue after tax: {money(d)}.").is_err());
    bound(d, "Discount: {money(d)}.").unwrap();
}

#[test]
fn only_a_proven_share_is_a_ratio() {
    // SUM(a) / SUM(b) is arithmetic, not a share.
    let m = "SELECT SUM(i.amount) / SUM(i.discount) AS r FROM invoices i";
    assert!(bound(m, "{ratio_percent(r)} of the amount.").is_err());
    // COUNT over another table, or a denominator with a condition the
    // numerator lacks, is no share either.
    let other = "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.status = 'open') / \
                 (SELECT COUNT(*) FROM payments k) AS share";
    assert!(bound(other, "{ratio_percent(share)} of the invoices are open.").is_err());
    let inverted = "SELECT (SELECT COUNT(*) FROM invoices k) / \
                    (SELECT COUNT(*) FROM invoices k WHERE k.status = 'open') AS share";
    assert!(bound(inverted, "{ratio_percent(share)} of the invoices.").is_err());
    let share = "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.status = 'open') / \
                 (SELECT COUNT(*) FROM invoices k) AS share";
    bound(share, "{ratio_percent(share)} of the invoices are open.").unwrap();
}

#[test]
fn pinned_fan_out_label_needs_list() {
    let ps = [entity(1)];
    let fan = "SELECT c.credit_limit AS credit_limit, c.city AS city FROM customers c \
               JOIN invoices i ON i.customer_id = c.id WHERE c.id = :p1";
    let tpl = "Limit {money(credit_limit)}.\n{list(city)}";
    assert!(bound_with(fan, tpl, &ps, None).is_err());
    bound_with(fan, "{list(credit_limit, city)}", &ps, None).unwrap();
    // Without the fan-out join the pinned row is one row.
    let one = "SELECT c.credit_limit AS credit_limit, c.city AS city FROM customers c \
               WHERE c.id = :p1";
    bound_with(one, tpl, &ps, None).unwrap();
    // An aggregate over the fan-out with the pinned entity's own column is
    // one row (no GROUP BY).
    let agg = "SELECT SUM(i.amount) AS total, c.credit_limit AS credit_limit FROM invoices i \
               JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1";
    bound_with(
        agg,
        "{param(p1)} owes {money(total)}, limit {money(credit_limit)}.",
        &ps,
        None,
    )
    .unwrap();
}

// ---- review fix wave ----

/// Validate on the fixture; `None` when the validator refuses the shape
/// (then the template never gets this far).
fn try_v(sql: &str, ps: &[Param]) -> Option<Validated> {
    validate(sql, &schema(), &public(), ps).ok()
}

#[test]
fn cte_aggregate_does_not_license_a_measure_word() {
    // Review A: an AVG over a CTE's SUM is an average, not a total.
    let m = "WITH t AS (SELECT i.customer_id AS customer_id, SUM(i.amount) AS s \
             FROM invoices i GROUP BY i.customer_id) SELECT AVG(t.s) AS x FROM t";
    if let Some(m) = try_v(m, &[]) {
        assert!(bind_on(&m, "Total: {money(x)}.", &[], &schema(), None).is_err());
        bind_on(&m, "Average: {money(x)}.", &[], &schema(), None).unwrap();
    }
}

#[test]
fn many_rows_print_only_with_list() {
    // Review B: row 0 of a multi-row result is not "the" value.
    let m = "WITH t AS (SELECT c.city AS city, SUM(i.amount) AS s FROM invoices i \
             JOIN customers c ON c.id = i.customer_id GROUP BY c.city) SELECT t.s AS s FROM t";
    if let Some(m) = try_v(m, &[]) {
        assert!(bind_on(&m, "Revenue: {money(s)}.", &[], &schema(), None).is_err());
        bind_on(&m, "{list(s)}", &[], &schema(), None).unwrap();
    }
    let rows = "SELECT i.amount AS a FROM invoices i WHERE i.status = 'open'";
    assert!(bound(rows, "Open: {money(a)}.").is_err());
    bound(rows, "{list(a)}").unwrap();
    // LIMIT 1 is one row.
    let one = "SELECT i.amount AS a FROM invoices i ORDER BY i.amount DESC LIMIT 1";
    bound(one, "The largest invoice is {money(a)}.").unwrap();
}

#[test]
fn top_n_words_need_their_sort_key() {
    // Review C: sorted by date, the rows are the newest, not the highest.
    let by_date = "SELECT i.issued AS issued, i.amount AS amount FROM invoices i \
                   ORDER BY i.issued DESC LIMIT 5";
    assert!(bound(by_date, "The highest invoices.\n{list(issued, amount)}").is_err());
    let by_amount = "SELECT i.issued AS issued, i.amount AS amount FROM invoices i \
                     ORDER BY i.amount DESC LIMIT 5";
    bound(by_amount, "The highest invoices: {list(issued, amount)}").unwrap();
}

#[test]
fn abbreviation_dots_end_no_sentence() {
    let m = "SELECT SUM(i.amount) AS revenue FROM invoices i";
    bound(m, "Omsætningen er {money(revenue)} kr. i alt.").unwrap();
}

#[test]
fn abbreviation_dot_before_lower_case_ends_no_sentence() {
    // Security review 2: `dvs. i alt` is one sentence, so `alt` (SUM)
    // finds the SUM slot printed before the abbreviation's dot. (A
    // qualifier such as `ekskl. moms` needs a column named for it, which
    // this fixture lacks.)
    let m = "SELECT SUM(i.amount) AS revenue FROM invoices i";
    bound(m, "{money(revenue)} er omsætningen, dvs. i alt.").unwrap();
}

#[test]
fn common_word_dot_ends_the_sentence() {
    // Security review 2: `no.` is no abbreviation. "Highest" in the second
    // sentence must not borrow the MAX slot of the first one.
    let m = "SELECT MAX(i.amount) AS top, SUM(i.amount) AS revenue FROM invoices i";
    assert!(bound(
        m,
        "Largest is {money(top)}, no. Highest is {money(revenue)}."
    )
    .is_err());
    // An abbreviation's dot before a capital ends the sentence too.
    assert!(bound(
        m,
        "Largest is {money(top)} kr. Highest is {money(revenue)}."
    )
    .is_err());
    // The honest twin: one sentence.
    bound(m, "Highest is {money(top)}, revenue {money(revenue)}.").unwrap();
}

#[test]
fn english_min_needs_a_min() {
    // Security review 2: English `min` is still a MIN word.
    let m = "SELECT SUM(i.amount) AS revenue FROM invoices i";
    assert!(bound(m, "The min revenue is {money(revenue)}.").is_err());
    let min = "SELECT MIN(i.amount) AS low FROM invoices i";
    bound(min, "The min invoice is {money(low)}.").unwrap();
}

#[test]
fn danish_min_is_a_possessive() {
    // Security review 2: Danish `min` (my) is no MIN word.
    // The method reads customers, so `kunde` names data it reads.
    let m = "SELECT SUM(i.amount) AS revenue FROM invoices i \
             JOIN customers c ON c.id = i.customer_id";
    let method = v(m, &[]);
    bind_lang(
        &method,
        "Omsætningen for min kunde er {money(revenue)}.",
        &[],
        &schema(),
        Some("DKK"),
        Lang::Da,
    )
    .unwrap();
}
