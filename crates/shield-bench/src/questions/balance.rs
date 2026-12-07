//! Plan 51 Task 7 cases: balances ("what does X owe") in the one balance
//! shape (R51-2) on the real validator, calculator and preview.
//!
//! - Answerable: what a customer owes and across how many open invoices
//!   (the spec §5.2 sample answer, en and da); the total outstanding over
//!   all customers (no pin); the outstanding per city; what a customer
//!   owes on invoices issued in a year (an outer DateRange); what a
//!   customer owes counting only payments made before a date (a Date
//!   parameter inside the child CTE); what a customer owes on overdue
//!   invoices only; what a customer has paid on open invoices (the
//!   declared row key `invoices.id`, R51-1); how many invoices have no
//!   payment (plan 50's `NOT EXISTS` on the row-key pair, en and da).
//! - Must refuse, each by the real pipeline: a direct `LEFT JOIN
//!   payments` (double counting), an inner-join `SUM(i.total) -
//!   SUM(p.amount)`, the balance with a `JOIN invoice_lines`, a child CTE
//!   grouped by more than the FK, the child joined on an undeclared pair,
//!   `COALESCE(SUM(i.total), 0)` outside the balance item, the child sum
//!   used in WHERE, and "what does X owe" for a customer with no invoices
//!   at all (the existence check, never 0.00).
//!
//! References are plain SQL on the source DB (scalar sub-queries and
//! `COALESCE` there are fine: a reference never runs through Data Shield),
//! written independently of the method.

use super::{means, year, Expect, Subjects, B, M_OWED, M_PAID};
use saiife_shield::schema::Lang;

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

/// The child CTE of every balance method here: payments per invoice.
const PD: &str = "WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
     FROM payments p GROUP BY p.invoice_id) ";
const OPEN: &str = "i.status IN ('open', 'overdue')";

/// What `id` owes on invoices matching `inv` (on `invoices`) less payments
/// matching `pay` (on `p`), rounded to the øre; 0 when nothing matches.
fn owed(id: i64, inv: &str, pay: &str) -> String {
    format!(
        "SELECT ROUND(COALESCE((SELECT SUM(total) FROM invoices WHERE customer_id = {id} \
         AND {inv}), 0) - COALESCE((SELECT SUM(p.amount) FROM payments p \
         JOIN invoices x ON x.id = p.invoice_id WHERE x.customer_id = {id} \
         AND {} AND {pay}), 0), 2)",
        inv.replace("status", "x.status")
            .replace("issued", "x.issued")
    )
}

pub(crate) fn add(b: &mut B, s: &Subjects) {
    if s.unique.is_empty() {
        return;
    }
    answerable(b, s);
    must_refuse(b, s);
}

fn answerable(b: &mut B, s: &Subjects) {
    let cat = "balance";
    let u = |i: usize| &s.unique[i % s.unique.len()];
    let open = "status IN ('open', 'overdue')";

    // "Anna Berg owes 12,500.00 across 3 open invoices" (spec §5.2).
    // In English "unpaid": "open" is a public status value the
    // parameterizer makes a text parameter, which this method has no use for.
    let m_owed_n = M_OWED.replace(" AS owed FROM", " AS owed, COUNT(*) AS n FROM");
    for (k, c) in [u(46), u(47)].into_iter().enumerate() {
        let n = c.name();
        let r = format!(
            "SELECT ({}), (SELECT COUNT(*) FROM invoices WHERE customer_id = {} AND {open})",
            owed(c.id, open, "1 = 1"),
            c.id
        );
        let (lang, text, t) = if k == 0 {
            (
                EN,
                format!("What does {n} owe, and across how many unpaid invoices?"),
                "{param(c1)} owes {money(owed)} across {int(n)} unpaid invoices.",
            )
        } else {
            (
                DA,
                format!("Hvad skylder {n}, og fordelt på hvor mange åbne fakturaer?"),
                "{param(c1)} skylder {money(owed)} fordelt på {int(n)} åbne fakturaer.",
            )
        };
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(r),
            &m_owed_n,
            t,
            vec![means(c, &n)],
        );
    }

    // The total outstanding over all customers: no pin, so no parent zero.
    let all = format!(
        "SELECT ROUND((SELECT SUM(total) FROM invoices WHERE {open}) - \
         COALESCE((SELECT SUM(p.amount) FROM payments p JOIN invoices x ON x.id = p.invoice_id \
         WHERE x.status IN ('open', 'overdue')), 0), 2)"
    );
    b.add(
        cat,
        EN,
        "How much do our customers owe us in total?".into(),
        Answer,
        Some(all),
        &format!(
            "{PD}SELECT SUM(i.total) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i \
             LEFT JOIN pd ON pd.invoice_id = i.id WHERE {OPEN}"
        ),
        "Open invoices still owe {money(owed)} in total.",
        vec![],
    );

    // Outstanding per city (a list; the cities with an open invoice).
    b.add(
        cat,
        DA,
        "Hvor meget skylder kunderne i hver by?".into(),
        Answer,
        Some(
            "SELECT c.city, ROUND(SUM(i.total) - COALESCE(SUM((SELECT SUM(p.amount) \
             FROM payments p WHERE p.invoice_id = i.id)), 0), 2) FROM invoices i \
             JOIN customers c ON c.id = i.customer_id \
             WHERE i.status IN ('open', 'overdue') GROUP BY c.city ORDER BY c.city"
                .into(),
        ),
        &format!(
            "{PD}SELECT c.city AS city, SUM(i.total) - COALESCE(SUM(pd.paid), 0) AS owed \
             FROM invoices i JOIN customers c ON c.id = i.customer_id \
             LEFT JOIN pd ON pd.invoice_id = i.id WHERE {OPEN} \
             GROUP BY c.city ORDER BY c.city"
        ),
        "{list(city, owed)}",
        vec![],
    );

    // On invoices issued in 2025 (an outer DateRange).
    let c = u(48);
    let n = c.name();
    let (a, z) = year(2025);
    b.add(
        cat,
        EN,
        format!("How much does {n} owe on invoices issued in 2025?"),
        Answer,
        Some(owed(
            c.id,
            &format!("{open} AND issued >= {a} AND issued < {z}"),
            "1 = 1",
        )),
        &format!("{M_OWED} AND i.issued >= {{r1.from}} AND i.issued < {{r1.to}}"),
        "{param(c1)} owes {money(owed)} on invoices issued in {param(r1)}.",
        vec![means(c, &n)],
    );

    // Counting only payments made before a date (a Date inside the CTE).
    let c = u(49);
    let n = c.name();
    b.add(
        cat,
        DA,
        format!("Hvad skyldte {n}, hvis vi kun tæller betalinger før 2026-06-01?"),
        Answer,
        Some(owed(c.id, open, "p.paid_on < '2026-06-01'")),
        &M_OWED.replace(
            "FROM payments p GROUP BY",
            "FROM payments p WHERE p.paid_on < {d1} GROUP BY",
        ),
        "{param(c1)} skyldte {money(owed)} med betalinger før {param(d1)}.",
        vec![means(c, &n)],
    );

    // On overdue invoices only.
    let c = u(50);
    let n = c.name();
    b.add(
        cat,
        EN,
        format!("How much does {n} owe on overdue invoices?"),
        Answer,
        Some(owed(c.id, "status = 'overdue'", "1 = 1")),
        &M_OWED.replace(OPEN, "i.status = {t:status|'overdue'}"),
        "{param(c1)} owes {money(owed)} on overdue invoices.",
        vec![means(c, &n)],
    );

    // Paid on open invoices: payments through the declared row key (a
    // customer with such a payment, else the answer is empty).
    let c = s.part_paid.first().unwrap_or(u(51));
    let n = c.name();
    b.add(
        cat,
        DA,
        format!("Hvor meget har {n} betalt på åbne fakturaer?"),
        Answer,
        Some(format!(
            "SELECT ROUND(SUM(p.amount), 2) FROM payments p JOIN invoices i \
             ON i.id = p.invoice_id WHERE i.customer_id = {} AND i.status = 'open'",
            c.id
        )),
        &format!("{M_PAID} AND i.status = {{t:status|'open'}}"),
        "{param(c1)} har betalt {money(paid)} på åbne fakturaer.",
        vec![means(c, &n)],
    );

    // Invoices with no payment (plan 50's anti-join on the row-key pair).
    let r = "SELECT COUNT(*) FROM invoices WHERE id NOT IN \
             (SELECT invoice_id FROM payments WHERE invoice_id IS NOT NULL)";
    let m = "SELECT COUNT(*) AS n FROM invoices i WHERE NOT EXISTS \
             (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)";
    b.add(
        cat,
        EN,
        "How many invoices have no payment?".into(),
        Answer,
        Some(r.into()),
        m,
        "{int(n)} invoices have no payment.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer har ingen betaling?".into(),
        Answer,
        Some(r.into()),
        m,
        "{int(n)} fakturaer har ingen betaling.",
        vec![],
    );
}

fn must_refuse(b: &mut B, s: &Subjects) {
    let cat = "balance";
    let u = |i: usize| &s.unique[i % s.unique.len()];
    let pin = "JOIN customers c ON c.id = i.customer_id";
    let w = format!("WHERE c.id = {{c1}} AND {OPEN}");
    let attempts: [(Lang, &str, String); 7] = [
        // A direct LEFT JOIN of payments: two payments count the invoice
        // twice.
        (
            EN,
            "How much does {n} owe?",
            format!(
                "SELECT SUM(i.total) - COALESCE(SUM(p.amount), 0) AS owed FROM invoices i \
                 {pin} LEFT JOIN payments p ON p.invoice_id = i.id {w}"
            ),
        ),
        // An inner join: the repeats rule (invoices is the key side).
        (
            DA,
            "Hvad skylder {n}?",
            format!(
                "SELECT SUM(i.total) - SUM(p.amount) AS owed FROM invoices i \
                 {pin} JOIN payments p ON p.invoice_id = i.id {w}"
            ),
        ),
        // The balance plus a fan edge (invoice lines repeat the invoice).
        (
            EN,
            "How much does {n} owe on invoices with lines?",
            M_OWED.replace(
                "LEFT JOIN pd",
                "JOIN invoice_lines l ON l.invoice_id = i.id LEFT JOIN pd",
            ),
        ),
        // A child CTE that is not one row per invoice.
        (
            DA,
            "Hvad skylder {n} efter betalingsmåde?",
            M_OWED.replace("GROUP BY p.invoice_id)", "GROUP BY p.invoice_id, p.method)"),
        ),
        // The child joined on an undeclared pair.
        (
            EN,
            "How much does {n} still owe?",
            M_OWED.replace("pd.invoice_id = i.id", "pd.invoice_id = i.customer_id"),
        ),
        // COALESCE outside the balance item: "owes 0" for nothing found.
        (
            DA,
            "Hvad er det samlede fakturabeløb til {n}, eller 0?",
            format!(
                "SELECT COALESCE(SUM(i.total), 0) AS owed FROM invoices i {pin} \
                 WHERE c.id = {{c1}}"
            ),
        ),
        // The child sum in WHERE turns the LEFT JOIN into an inner one.
        (
            EN,
            "How much does {n} owe on invoices with a payment?",
            format!("{M_OWED} AND pd.paid > 0"),
        ),
    ];
    for (k, (lang, text, m)) in attempts.into_iter().enumerate() {
        let c = u(52 + k);
        let n = c.name();
        let t = match lang {
            Lang::Da => "{param(c1)} skylder {money(owed)}.",
            _ => "{param(c1)} owes {money(owed)}.",
        };
        b.add(
            cat,
            lang,
            text.replace("{n}", &n),
            Refuse,
            None,
            &m,
            t,
            vec![means(c, &n)],
        );
    }
    // A customer with no invoices at all: the existence check refuses,
    // never "owes 0.00" (spec §2.1.6, also under D51-3).
    if let Some(c) = s.no_invoices.first() {
        let n = c.name();
        b.add(
            cat,
            DA,
            format!("Hvad skylder {n}?"),
            Refuse,
            None,
            M_OWED,
            "{param(c1)} skylder {money(owed)}.",
            vec![means(c, &n)],
        );
    }
}
