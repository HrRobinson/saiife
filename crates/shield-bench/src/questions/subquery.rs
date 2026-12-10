//! Plan 50 Task 7 cases: the three sub-query forms on the real validator,
//! calculator and preview.
//!
//! - `antijoin` (R50-1 `NOT EXISTS`, R50-3 the `LEFT JOIN … IS NULL` form):
//!   customers with no invoices in a year (an inner DateRange), with no
//!   open invoices (a status inside), never invoiced in both forms of one
//!   question, in a city (an outer Text parameter); products never sold
//!   (`invoice_lines.product_id`); no overdue invoice in a year (the LEFT
//!   form with an ON filter and an inner DateRange). "Invoices with no
//!   payment" is a `balance` case (plan 51: `invoices.id` is a declared
//!   row key; invoices stays no entity, D50-1).
//! - `semijoin` (R50-1 `EXISTS`): customers with an overdue invoice,
//!   invoices of vip customers (the parent direction), products sold in a
//!   quantity above N (a number inside).
//! - `scalar_cmp` (R50-4): invoices above the average invoice, a year's
//!   invoices above another year's average (an outer and an inner
//!   DateRange), products above the average unit price (ruling R7: the
//!   bench has no credit limit), customers above the average customer
//!   total (the D50-2 CTE).
//! - Must refuse, each by the real pipeline: the average of a year with no
//!   invoices (`calculate: empty_result`, never a count of 0); a LEFT JOIN
//!   summed per city, a `NOT IN (SELECT …)`, a correlated scalar ("above
//!   their customer's average", ruling R7) and a LEFT JOIN whose right-side
//!   filter sits in WHERE (Review Focus 1), each `validate:
//!   construct_not_allowed`.
//!
//! References are plain SQL on the source DB, written independently of the
//! method (`NOT IN`, `GROUP BY`, no aliases shared with it).

use super::{lit, year, Expect, Subjects, B};
use saiife_shield::schema::Lang;

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

const NO_INV_IN: &str = "SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
     (SELECT 1 FROM invoices i WHERE i.customer_id = c.id AND i.issued >= {r1.from} AND i.issued < {r1.to})";
const NO_OPEN: &str = "SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
     (SELECT 1 FROM invoices i WHERE i.customer_id = c.id AND i.status = {t:status|'open'})";
const NEVER_LEFT: &str = "SELECT COUNT(*) AS n FROM customers c \
     LEFT JOIN invoices i ON i.customer_id = c.id WHERE i.customer_id IS NULL";
const NEVER_NE: &str = "SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
     (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
const NONE_CITY: &str = "SELECT COUNT(*) AS n FROM customers c WHERE c.city = {t:city} \
     AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
const NEVER_SOLD: &str = "SELECT COUNT(*) AS n FROM products p WHERE NOT EXISTS \
     (SELECT 1 FROM invoice_lines l WHERE l.product_id = p.id)";
const NO_OVERDUE_LEFT: &str = "SELECT COUNT(*) AS n FROM customers c \
     LEFT JOIN invoices i ON i.customer_id = c.id AND i.status = {t:status|'overdue'} \
     AND i.issued >= {r1.from} AND i.issued < {r1.to} WHERE i.customer_id IS NULL";

const HAS_OVERDUE: &str = "SELECT COUNT(*) AS n FROM customers c WHERE EXISTS \
     (SELECT 1 FROM invoices i WHERE i.customer_id = c.id AND i.status = {t:status|'overdue'})";
const VIP_INV: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE EXISTS \
     (SELECT 1 FROM customers c WHERE c.id = i.customer_id AND c.segment = {t:segment|'vip'})";
const VIP_SUM: &str = "SELECT SUM(i.total) AS total FROM invoices i WHERE EXISTS \
     (SELECT 1 FROM customers c WHERE c.id = i.customer_id AND c.segment = {t:segment|'vip'})";
const SOLD_OVER: &str = "SELECT COUNT(*) AS n FROM products p WHERE EXISTS \
     (SELECT 1 FROM invoice_lines l WHERE l.product_id = p.id AND l.quantity > {num1})";

const ABOVE_AVG: &str =
    "SELECT COUNT(*) AS n FROM invoices i WHERE i.total > (SELECT AVG(x.total) FROM invoices x)";
const ABOVE_AVG_OF: &str = "SELECT COUNT(*) AS n FROM invoices i \
     WHERE i.issued >= {r1.from} AND i.issued < {r1.to} AND i.total > \
     (SELECT AVG(x.total) FROM invoices x WHERE x.issued >= {r2.from} AND x.issued < {r2.to})";
const PRICE_ABOVE: &str = "SELECT COUNT(*) AS n FROM products p \
     WHERE p.unit_price > (SELECT AVG(q.unit_price) FROM products q)";
const CUST_ABOVE: &str = "WITH t AS (SELECT i.customer_id AS cid, SUM(i.total) AS total \
     FROM invoices i GROUP BY i.customer_id) \
     SELECT COUNT(*) AS n FROM t WHERE t.total > (SELECT AVG(u.total) FROM t u)";
const ABOVE_AVG_IN: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE i.total > \
     (SELECT AVG(x.total) FROM invoices x WHERE x.issued >= {r1.from} AND x.issued < {r1.to})";

// Must refuse (the method a planner could write; the validator or the
// calculator refuses it).
const CITY_LEFT_SUM: &str = "SELECT c.city, SUM(i.total) AS total FROM customers c \
     LEFT JOIN invoices i ON i.customer_id = c.id GROUP BY c.city ORDER BY c.city";
const NOT_IN: &str = "SELECT COUNT(*) AS n FROM customers c \
     WHERE c.id NOT IN (SELECT i.customer_id FROM invoices i)";
const CORRELATED: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE i.total > \
     (SELECT AVG(x.total) FROM invoices x WHERE x.customer_id = i.customer_id)";
const LEFT_WHERE: &str = "SELECT COUNT(*) AS n FROM customers c \
     LEFT JOIN invoices i ON i.customer_id = c.id \
     WHERE i.customer_id IS NULL AND i.status = {t:status|'open'}";

/// The number of customers with no invoice matching `cond` (on `i`).
fn no_inv_ref(cond: &str) -> String {
    format!(
        "SELECT COUNT(*) FROM customers WHERE id NOT IN \
         (SELECT customer_id FROM invoices i WHERE {cond})"
    )
}

pub(crate) fn add(b: &mut B, s: &Subjects) {
    antijoin(b, s);
    semijoin(b);
    scalar_cmp(b);
}

fn antijoin(b: &mut B, s: &Subjects) {
    let cat = "antijoin";
    let (a, z) = year(2025);
    let r = no_inv_ref(&format!("issued >= {a} AND issued < {z}"));
    b.add(
        cat,
        EN,
        "How many customers had no invoices in 2025?".into(),
        Answer,
        Some(r.clone()),
        NO_INV_IN,
        "{int(n)} customers had no invoices in {param(r1)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder fik ingen fakturaer i 2025?".into(),
        Answer,
        Some(r),
        NO_INV_IN,
        "{int(n)} kunder fik ingen fakturaer i {param(r1)}.",
        vec![],
    );
    let r = no_inv_ref("status = 'open'");
    b.add(
        cat,
        EN,
        "How many customers have no open invoices?".into(),
        Answer,
        Some(r.clone()),
        NO_OPEN,
        "{int(n)} customers have no open invoices.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder har ingen åbne fakturaer?".into(),
        Answer,
        Some(r),
        NO_OPEN,
        "{int(n)} kunder har ingen åbne fakturaer.",
        vec![],
    );
    // One question in its two forms: the LEFT form (en), NOT EXISTS (da).
    let r = no_inv_ref("1 = 1");
    b.add(
        cat,
        EN,
        "How many customers have never been invoiced?".into(),
        Answer,
        Some(r.clone()),
        NEVER_LEFT,
        "{int(n)} customers have never been invoiced.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder har aldrig fået en faktura?".into(),
        Answer,
        Some(r),
        NEVER_NE,
        "{int(n)} kunder har aldrig fået en faktura.",
        vec![],
    );
    for (k, i) in [3usize, 7].into_iter().enumerate() {
        let ci = s.cities[i % s.cities.len()].clone();
        let r = format!(
            "SELECT COUNT(*) FROM customers WHERE city = {} AND id NOT IN \
             (SELECT customer_id FROM invoices)",
            lit(&ci)
        );
        let (lang, text, t) = if k == 0 {
            (
                EN,
                format!("How many customers in {ci} have no invoices?"),
                "{int(n)} customers in {param(t:city)} have no invoices.",
            )
        } else {
            (
                DA,
                format!("Hvor mange kunder i {ci} har ingen fakturaer?"),
                "{int(n)} kunder i {param(t:city)} har ingen fakturaer.",
            )
        };
        b.add(cat, lang, text, Answer, Some(r), NONE_CITY, t, vec![]);
    }
    b.add(
        cat,
        EN,
        "How many products have never been sold?".into(),
        Answer,
        Some(
            "SELECT COUNT(*) FROM products WHERE id NOT IN (SELECT product_id FROM invoice_lines)"
                .into(),
        ),
        NEVER_SOLD,
        "{int(n)} products have never been sold.",
        vec![],
    );
    let (a, z) = year(2025);
    b.add(
        cat,
        DA,
        "Hvor mange kunder havde ingen forfaldne fakturaer i 2025?".into(),
        Answer,
        Some(no_inv_ref(&format!(
            "status = 'overdue' AND issued >= {a} AND issued < {z}"
        ))),
        NO_OVERDUE_LEFT,
        "{int(n)} kunder havde ingen forfaldne fakturaer i {param(r1)}.",
        vec![],
    );
    // Must refuse: a LEFT JOIN summed per group (the empty side would be
    // a silent NULL or 0), `NOT IN (SELECT …)`, and a LEFT JOIN whose
    // right-side filter sits in WHERE (always empty: it would print 0).
    b.add(
        cat,
        EN,
        "What is the invoice total for every city, including cities with no invoices?".into(),
        Refuse,
        None,
        CITY_LEFT_SUM,
        "{list(city, total)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder er ikke blandt dem, der har fået fakturaer?".into(),
        Refuse,
        None,
        NOT_IN,
        "{int(n)} kunder.",
        vec![],
    );
    b.add(
        cat,
        EN,
        "How many customers have no open invoices, counting only open ones?".into(),
        Refuse,
        None,
        LEFT_WHERE,
        "{int(n)} customers have no open invoices.",
        vec![],
    );
}

fn semijoin(b: &mut B) {
    let cat = "semijoin";
    let r = "SELECT COUNT(DISTINCT customer_id) FROM invoices WHERE status = 'overdue'";
    b.add(
        cat,
        EN,
        "How many customers have an overdue invoice?".into(),
        Answer,
        Some(r.into()),
        HAS_OVERDUE,
        "{int(n)} customers have an overdue invoice.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder har en forfalden faktura?".into(),
        Answer,
        Some(r.into()),
        HAS_OVERDUE,
        "{int(n)} kunder har en forfalden faktura.",
        vec![],
    );
    // The parent direction: invoices whose customer is vip.
    let vip = "customer_id IN (SELECT id FROM customers WHERE segment = 'vip')";
    b.add(
        cat,
        EN,
        "How many invoices belong to vip customers?".into(),
        Answer,
        Some(format!("SELECT COUNT(*) FROM invoices WHERE {vip}")),
        VIP_INV,
        "{int(n)} invoices belong to vip customers.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad er det samlede beløb på fakturaer til vip-kunder?".into(),
        Answer,
        Some(format!("SELECT SUM(total) FROM invoices WHERE {vip}")),
        VIP_SUM,
        "Fakturaerne til vip-kunder er på {money(total)} i alt.",
        vec![],
    );
    let r = |q: &str| {
        format!(
            "SELECT COUNT(*) FROM products WHERE id IN \
             (SELECT product_id FROM invoice_lines WHERE quantity > {q})"
        )
    };
    b.add(
        cat,
        EN,
        "How many products have been sold in a quantity above 30?".into(),
        Answer,
        Some(r("30")),
        SOLD_OVER,
        "{int(n)} products have been sold in a quantity above {param(num1)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange produkter er solgt i et antal over 25?".into(),
        Answer,
        Some(r("25")),
        SOLD_OVER,
        "{int(n)} produkter er solgt i et antal over {param(num1)}.",
        vec![],
    );
}

fn scalar_cmp(b: &mut B) {
    let cat = "scalar_cmp";
    let r = "SELECT COUNT(*) FROM invoices WHERE total > (SELECT AVG(total) FROM invoices)";
    b.add(
        cat,
        EN,
        "How many invoices are above the average invoice?".into(),
        Answer,
        Some(r.into()),
        ABOVE_AVG,
        "{int(n)} invoices are above the average invoice.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer er over den gennemsnitlige faktura?".into(),
        Answer,
        Some(r.into()),
        ABOVE_AVG,
        "{int(n)} fakturaer er over den gennemsnitlige faktura.",
        vec![],
    );
    let (a5, z5) = year(2025);
    let (a4, z4) = year(2024);
    b.add(
        cat,
        EN,
        "How many invoices in 2025 were above the average invoice of 2024?".into(),
        Answer,
        Some(format!(
            "SELECT COUNT(*) FROM invoices WHERE issued >= {a5} AND issued < {z5} AND total > \
             (SELECT AVG(total) FROM invoices WHERE issued >= {a4} AND issued < {z4})"
        )),
        ABOVE_AVG_OF,
        "{int(n)} invoices in {param(r1)} were above the average invoice of {param(r2)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange produkter har en stykpris over den gennemsnitlige stykpris?".into(),
        Answer,
        Some(
            "SELECT COUNT(*) FROM products WHERE unit_price > (SELECT AVG(unit_price) FROM products)"
                .into(),
        ),
        PRICE_ABOVE,
        "{int(n)} produkter har en stykpris over gennemsnittet.",
        vec![],
    );
    let r = "SELECT COUNT(*) FROM (SELECT SUM(total) AS s FROM invoices GROUP BY customer_id) \
             WHERE s > (SELECT AVG(s) FROM (SELECT SUM(total) AS s FROM invoices GROUP BY customer_id))";
    b.add(
        cat,
        EN,
        "How many customers have been invoiced more than the average customer?".into(),
        Answer,
        Some(r.into()),
        CUST_ABOVE,
        "{int(n)} customers have been invoiced more than the average customer.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder er faktureret for mere end gennemsnitskunden?".into(),
        Answer,
        Some(r.into()),
        CUST_ABOVE,
        "{int(n)} kunder er faktureret for mere end gennemsnitskunden.",
        vec![],
    );
    // Must refuse: an average over no rows (`empty_result`, never a count
    // of 0) and a correlated scalar (ruling R7).
    b.add(
        cat,
        EN,
        "How many invoices are above the average invoice of 2099?".into(),
        Refuse,
        None,
        ABOVE_AVG_IN,
        "{int(n)} invoices are above the average invoice of {param(r1)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer er over deres kundes gennemsnitlige faktura?".into(),
        Refuse,
        None,
        CORRELATED,
        "{int(n)} fakturaer er over deres kundes gennemsnit.",
        vec![],
    );
}
