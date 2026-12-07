//! Plan 49 Task 7 cases (R49-4): top-N with a bound `LIMIT :pN`.
//!
//! Each list groups by something that is no identifier (cities, segments,
//! payment methods, months, product categories) and orders by a sum of
//! money, so a tie at the cut is not expected; N is written in digits, as
//! `ten` and as Danish `tre`. Also:
//! - a tie case: the 4 largest product categories by number of products
//!   (the generator's fixed product list has 6, 5, 4, then five 3s). It
//!   prints the counts only, so which tied category is cut is no part of
//!   the answer, and the answer gets the tie note;
//! - N above the list cap (150 invoices, cap 100): 100 rows, the total 150;
//! - must-refuse `top 0` (`not a row count`, refused locally);
//! - owner ruling O-2 (plan 49 T5): `the first N`, `the last N`, `de N
//!   første`, `de N sidste` need an order (`by X`, `efter X`); without one
//!   they must refuse (`ROW_ORDER_MISSING`), with one they answer. Owner
//!   decision 4: X must be a column name the cloud sees (an aliased column
//!   by its alias only: `by amount`, `efter total`) or a period unit word
//!   (`efter måned`); `by Anna` and `by revenue` (no such column) must
//!   refuse, and so must a period value such as `efter januar` (plan 49
//!   T9a: "after January").
//!
//! The older `top_n` cases print customer names as hidden-value labels
//! (`[hidden A]`, Task 8).

use super::{year, Expect, Subjects, B};
use saiife_shield::schema::Lang;

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

pub(crate) fn add(b: &mut B, _s: &Subjects) {
    let cat = "topn_bound";
    let m_city_year = "SELECT c.city AS city, SUM(i.total) AS revenue FROM invoices i \
                       JOIN customers c ON c.id = i.customer_id \
                       WHERE i.issued >= {r1.from} AND i.issued < {r1.to} \
                       GROUP BY c.city ORDER BY revenue DESC LIMIT {n1}";
    let r_city_year = |n: u32, y: u32| {
        let (a, z) = year(y);
        format!(
            "SELECT c.city, ROUND(SUM(i.total), 2) FROM invoices i \
             JOIN customers c ON c.id = i.customer_id WHERE i.issued >= {a} AND i.issued < {z} \
             GROUP BY c.city ORDER BY 2 DESC LIMIT {n}"
        )
    };
    b.add(
        cat,
        EN,
        "Which are the top 3 cities by revenue in 2025?".into(),
        Answer,
        Some(r_city_year(3, 2025)),
        m_city_year,
        "{list(city, revenue)}",
        vec![],
    );
    b.add(
        cat,
        EN,
        "List the top ten cities by revenue in 2024.".into(),
        Answer,
        Some(r_city_year(10, 2024)),
        m_city_year,
        "{list(city, revenue)}",
        vec![],
    );
    let m_city = "SELECT c.city AS city, SUM(i.total) AS revenue FROM invoices i \
                  JOIN customers c ON c.id = i.customer_id \
                  GROUP BY c.city ORDER BY revenue DESC LIMIT {n1}";
    b.add(
        cat,
        DA,
        "Vis de 5 største byer efter omsætning.".into(),
        Answer,
        Some(
            "SELECT c.city, ROUND(SUM(i.total), 2) FROM invoices i \
             JOIN customers c ON c.id = i.customer_id GROUP BY c.city ORDER BY 2 DESC LIMIT 5"
                .into(),
        ),
        m_city,
        "{list(city, revenue)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvilke er de tre største segmenter målt på omsætning?".into(),
        Answer,
        Some(
            "SELECT c.segment, ROUND(SUM(i.total), 2) FROM invoices i \
             JOIN customers c ON c.id = i.customer_id GROUP BY c.segment ORDER BY 2 DESC LIMIT 3"
                .into(),
        ),
        "SELECT c.segment AS segment, SUM(i.total) AS revenue FROM invoices i \
         JOIN customers c ON c.id = i.customer_id \
         GROUP BY c.segment ORDER BY revenue DESC LIMIT {n1}",
        "{list(segment, revenue)}",
        vec![],
    );
    b.add(
        cat,
        EN,
        "Show the bottom 2 payment methods by amount.".into(),
        Answer,
        Some(
            "SELECT method, ROUND(SUM(amount), 2) FROM payments GROUP BY method \
             ORDER BY 2 ASC LIMIT 2"
                .into(),
        ),
        "SELECT y.method AS method, SUM(y.amount) AS paid FROM payments y \
         GROUP BY y.method ORDER BY paid ASC LIMIT {n1}",
        "{list(method, paid)}",
        vec![],
    );
    let (a, z) = year(2024);
    b.add(
        cat,
        EN,
        "What were the 3 best months by revenue in 2024?".into(),
        Answer,
        Some(format!(
            "SELECT strftime('%Y-%m', issued), ROUND(SUM(total), 2) FROM invoices \
             WHERE issued >= {a} AND issued < {z} GROUP BY 1 ORDER BY 2 DESC LIMIT 3"
        )),
        "SELECT strftime('%Y-%m', i.issued) AS month, SUM(i.total) AS revenue FROM invoices i \
         WHERE i.issued >= {r1.from} AND i.issued < {r1.to} \
         GROUP BY strftime('%Y-%m', i.issued) ORDER BY revenue DESC LIMIT {n1}",
        "{list(month, revenue)}",
        vec![],
    );
    // A tie at the cut: 6, 5, 4, then 3 and 3.
    b.add(
        cat,
        EN,
        "How many products do the 4 largest product categories hold?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM products GROUP BY category ORDER BY 1 DESC LIMIT 4".into()),
        "SELECT COUNT(*) AS n FROM products p GROUP BY p.category ORDER BY n DESC LIMIT {n1}",
        "{list(n)}",
        vec![],
    );
    // N above the list cap: the cap note counts 150, never 151.
    b.add(
        cat,
        EN,
        "Show the 150 largest invoices by total.".into(),
        Answer,
        Some("SELECT ROUND(total, 2) FROM invoices ORDER BY total DESC LIMIT 150".into()),
        "SELECT i.total FROM invoices i ORDER BY i.total DESC LIMIT {n1}",
        "{list(total)}",
        vec![],
    );
    // Must refuse: no list has 0 rows to show.
    b.add(
        cat,
        EN,
        "Show the top 0 cities by revenue.".into(),
        Refuse,
        None,
        m_city,
        "{list(city, revenue)}",
        vec![],
    );

    // Owner ruling O-2: first/last N with an order word answers.
    let r_city = |n: u32| {
        format!(
            "SELECT c.city, ROUND(SUM(i.total), 2) FROM invoices i \
             JOIN customers c ON c.id = i.customer_id GROUP BY c.city ORDER BY 2 DESC LIMIT {n}"
        )
    };
    b.add(
        cat,
        EN,
        "Show the first 3 cities by amount.".into(),
        Answer,
        Some(r_city(3)),
        m_city,
        "{list(city, revenue)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Vis de 4 første byer efter total.".into(),
        Answer,
        Some(r_city(4)),
        m_city,
        "{list(city, revenue)}",
        vec![],
    );
    // Without one it must refuse: "first" names no order a method applies.
    // Owner decision 4: neither does a word that is no column name the
    // cloud sees (an aliased column by its alias) or period word.
    for (lang, text) in [
        (EN, "Show the first 10 customers."),
        (DA, "Vis de 10 første kunder."),
        (EN, "Show the last 5 cities."),
        (DA, "Vis de 5 sidste byer."),
        (EN, "Show the first 3 cities by Anna."),
        (EN, "Show the first 3 cities by revenue."),
        (DA, "Vis de 4 første byer efter omsætning."),
        (DA, "Vis de 5 sidste byer efter Anna."),
        // Plan 49 T9a (owner ruling 2026-12-03): a month name after
        // `efter` is a period value ("after January"), not an order:
        // ambiguous, so it must refuse (`ROW_ORDER_MISSING`), never guess.
        (DA, "Vis de 3 første byer efter januar."),
    ] {
        b.add(
            cat,
            lang,
            text.into(),
            Refuse,
            None,
            m_city,
            "{list(city, revenue)}",
            vec![],
        );
    }
}
