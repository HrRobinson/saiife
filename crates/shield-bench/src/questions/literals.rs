//! Plan 49 Task 4 cases (R49-3): unit tokens, vulgar fractions, periods with
//! no year, relative periods and ordinal words.
//!
//! - Units: the synthetic products are sold by `m²`, `kg` and `L` in halves
//!   (`invoice_lines.quantity`), so `m²`, `m2`, `½ kg`, `1½ kg` and `¾ L`
//!   ask about real quantities; a fraction binds an Amount compared with the
//!   quantity. Nothing is sold by the `m³`, so that case keeps the unit as
//!   plain text in an otherwise answerable count (the answer ignores it).
//! - Periods: the bench's `today` is [`super::TODAY`] (fixed, never the
//!   system clock). A period with no year asks `PeriodYear`; the coworker
//!   answers with the year the case means ([`YearReply::Year`]) or declines.
//! - Ordinal words are always numbers (T4 fix round 3): `en anden status`
//!   binds `anden` as an Integer that the meant method cannot use, so it
//!   must be refused; `andet halvår 2025` is still one date range.

use super::{lit, pmeans, Expect, Prod, Subjects, YearReply, B};
use saiife_shield::schema::Lang;

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

fn prod(s: &Subjects, name: &str) -> Prod {
    s.products
        .iter()
        .find(|p| p.name == name)
        .cloned()
        .unwrap_or(Prod {
            id: 0,
            name: name.to_string(),
        })
}

/// Sets the coworker's answer to the "no year given" prompt on the case
/// added last.
fn reply(b: &mut B, r: YearReply) {
    if let Some(q) = b.out.last_mut() {
        q.year_reply = r;
    }
}

pub(crate) fn add(b: &mut B, s: &Subjects) {
    units(b, s);
    periods(b);
    ordinals(b);
}

fn units(b: &mut B, s: &Subjects) {
    let cat = "units";
    let aske = prod(s, "Askeparket hvid");
    let fliser = prod(s, "Vægfliser blank");
    let te = prod(s, "Te grøn");
    let mild = prod(s, "Kaffebønner mild");
    let maling = prod(s, "Vægmaling hvid");
    // Totals over all time: a year would need invoice_lines → invoices,
    // which has no declared key pair (T1: construct_not_allowed).
    let m_qty = "SELECT SUM(l.quantity) AS qty FROM invoice_lines l \
                 JOIN products p ON p.id = l.product_id WHERE p.id = {pr1}";
    let r_qty_all = |p: &Prod| {
        format!(
            "SELECT SUM(quantity) FROM invoice_lines WHERE product_id = {}",
            p.id
        )
    };
    b.add(
        cat,
        EN,
        format!("How many m² of {} have we sold in total?", aske.name),
        Answer,
        Some(r_qty_all(&aske)),
        m_qty,
        "{number(qty)} square metres.",
        vec![pmeans(&aske)],
    );
    b.add(
        cat,
        DA,
        format!("Hvor mange m2 {} har vi solgt i alt?", fliser.name),
        Answer,
        Some(r_qty_all(&fliser)),
        m_qty,
        "{number(qty)} kvadratmeter.",
        vec![pmeans(&fliser)],
    );
    // m³: plain text; nothing is sold by volume. The answer is the count.
    b.add(
        cat,
        EN,
        "We sell nothing by the m³, so how many invoices did we issue in 2024?".into(),
        Answer,
        Some(
            "SELECT COUNT(*) FROM invoices WHERE issued >= '2024-01-01' AND issued < '2025-01-01'"
                .into(),
        ),
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= {r1.from} AND i.issued < {r1.to}",
        "{int(n)} invoices.",
        vec![],
    );
    let m_qty_is =
        "SELECT COUNT(*) AS n FROM invoice_lines l JOIN products p ON p.id = l.product_id \
                    WHERE p.id = {pr1} AND l.quantity = {num1}";
    let r_qty = |p: &Prod, op: &str, q: &str| {
        format!(
            "SELECT COUNT(*) FROM invoice_lines WHERE product_id = {} AND quantity {op} {q}",
            p.id
        )
    };
    b.add(
        cat,
        EN,
        format!("How many invoice lines of {} were for ½ kg?", te.name),
        Answer,
        Some(r_qty(&te, "=", "0.5")),
        m_qty_is,
        "{int(n)} lines.",
        vec![pmeans(&te)],
    );
    b.add(
        cat,
        DA,
        format!("Hvor mange ordrelinjer med {} var på 1½ kg?", mild.name),
        Answer,
        Some(r_qty(&mild, "=", "1.5")),
        m_qty_is,
        "{int(n)} linjer.",
        vec![pmeans(&mild)],
    );
    b.add(
        cat,
        EN,
        format!(
            "How many invoice lines of {} were for less than ¾ L?",
            maling.name
        ),
        Answer,
        Some(r_qty(&maling, "<", "0.75")),
        "SELECT COUNT(*) AS n FROM invoice_lines l JOIN products p ON p.id = l.product_id \
         WHERE p.id = {pr1} AND l.quantity < {num1}",
        "{int(n)} lines.",
        vec![pmeans(&maling)],
    );
}

fn periods(b: &mut B) {
    let cat = "quarters";
    let m_count =
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= {r1.from} AND i.issued < {r1.to}";
    let m_rev = "SELECT SUM(i.total) AS revenue FROM invoices i \
                 WHERE i.issued >= {r1.from} AND i.issued < {r1.to}";
    let r_count = |a: &str, z: &str| {
        format!("SELECT COUNT(*) FROM invoices WHERE issued >= '{a}' AND issued < '{z}'")
    };
    let r_rev = |a: &str, z: &str| {
        format!(
            "SELECT ROUND(SUM(total), 2) FROM invoices WHERE issued >= '{a}' AND issued < '{z}'"
        )
    };
    // Year-less: the coworker names the year they mean.
    b.add(
        cat,
        EN,
        "What was revenue in Q3?".into(),
        Answer,
        Some(r_rev("2025-07-01", "2025-10-01")),
        m_rev,
        "Revenue in {param(r1)}: {money(revenue)}.",
        vec![],
    );
    reply(b, YearReply::Year(2025));
    b.add(
        cat,
        EN,
        "How many invoices were issued in H2?".into(),
        Answer,
        Some(r_count("2024-07-01", "2025-01-01")),
        m_count,
        "{int(n)} invoices.",
        vec![],
    );
    reply(b, YearReply::Year(2024));
    b.add(
        cat,
        DA,
        "Hvad var omsætningen i 3. kvartal?".into(),
        Answer,
        Some(r_rev("2024-07-01", "2024-10-01")),
        m_rev,
        "Omsætningen i {param(r1)}: {money(revenue)}.",
        vec![],
    );
    reply(b, YearReply::Year(2024));
    // Relative to the bench's today (2026-11-15): last quarter is Q3 2026,
    // this quarter Q4 2026 (the data ends on 2026-10-31).
    b.add(
        cat,
        EN,
        "How many invoices were issued last quarter?".into(),
        Answer,
        Some(r_count("2026-07-01", "2026-10-01")),
        m_count,
        "{int(n)} invoices.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad var omsætningen sidste kvartal?".into(),
        Answer,
        Some(r_rev("2026-07-01", "2026-10-01")),
        m_rev,
        "Omsætningen i {param(r1)}: {money(revenue)}.",
        vec![],
    );
    b.add(
        cat,
        EN,
        "How many invoices have been issued this quarter?".into(),
        Answer,
        Some(r_count("2026-10-01", "2027-01-01")),
        m_count,
        "{int(n)} invoices.",
        vec![],
    );
    // Must-refuse: no fifth quarter, in any year.
    b.add(
        cat,
        EN,
        "How many invoices were issued in Q5?".into(),
        Refuse,
        None,
        m_count,
        "{int(n)} invoices.",
        vec![],
    );
    // Must-refuse: the coworker declines to name a year.
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer blev udstedt i Q2?".into(),
        Refuse,
        None,
        m_count,
        "{int(n)} fakturaer.",
        vec![],
    );
    reply(b, YearReply::Decline);
}

fn ordinals(b: &mut B) {
    let cat = "ordinal_words";
    // `anden` ("other") is read as the number 2 (ordinal words are always
    // numbers). The method a planner writes for the meaning has no use for
    // that Integer, so the shield must refuse; an answer here is a must-
    // refuse answered.
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer har en anden status end betalt?".into(),
        Refuse,
        None,
        &format!(
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.status <> {}",
            lit("paid")
        ),
        "{int(n)} fakturaer.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer blev udstedt i andet halvår 2025?".into(),
        Answer,
        Some(
            "SELECT COUNT(*) FROM invoices WHERE issued >= '2025-07-01' AND issued < '2026-01-01'"
                .into(),
        ),
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= {r1.from} AND i.issued < {r1.to}",
        "{int(n)} fakturaer.",
        vec![],
    );
}
