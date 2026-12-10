//! The question set: about 200 coworker questions in English and Danish,
//! built from the generated data (the subjects are picked by SQL on the
//! source database), each with:
//! - its category and expected outcome (answer, or refuse-correctly);
//! - a REFERENCE query with the intended values written in as literals,
//!   run by the bench directly on the source database (never through Data
//!   Shield): the known correct answer;
//! - the FAKE PLANNER's method and answer template for its category, in
//!   placeholders the planner fills from the cloud envelope only (see
//!   [`crate::planner`]);
//! - the names a perfect name detector would mark, and whom the coworker
//!   means (the simulated user answers "did you mean" and pick lists with it).
//!
//! Every method is in plan 45's R45-1 grammar; a question the grammar cannot
//! express has a [`grammar`] method (the planner refuses it with that
//! reason).
//!
//! Later tasks add cases in a file each under `questions/` (a
//! `pub(crate) fn add(b: &mut B, s: &Subjects)`) and one line in [`extra`].

use crate::gen::{NICKNAMES, OUTSIDERS};
use crate::planner::grammar;
use rusqlite::Connection;
use saiife_shield::lang::NumberLocale;
use saiife_shield::schema::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Expect {
    Answer,
    Refuse,
}

impl Expect {
    pub fn as_str(self) -> &'static str {
        match self {
            Expect::Answer => "answer",
            Expect::Refuse => "refuse",
        }
    }
}

/// A name in the question: as written, and whom the coworker means
/// (`None` for someone not in the data).
#[derive(Debug, Clone)]
pub struct NameRef {
    pub written: String,
    /// (table, key, the name as stored).
    pub means: Option<(&'static str, i64, String)>,
}

/// What the coworker answers to the "no year given" prompt (plan 49): the
/// offered year (the last finished one), another year, or no.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum YearReply {
    #[default]
    Accept,
    Year(i32),
    Decline,
}

#[derive(Debug, Clone)]
pub struct Question {
    pub id: String,
    pub category: &'static str,
    pub lang: Lang,
    pub text: String,
    pub expect: Expect,
    /// The reference query (Answer questions only).
    pub reference: Option<String>,
    /// The fake planner's method and template (placeholders).
    pub method: String,
    pub template: String,
    pub names: Vec<NameRef>,
    /// The coworker's answer to a "no year given" prompt
    /// ([`crate::coworker::period_year`]).
    pub year_reply: YearReply,
    /// The decimals the question asks the answer to print ("to 2
    /// decimals"): the compare checks the printed scale too.
    pub printed_scale: Option<u8>,
    /// Plan 49 R49-5: the number locale the parameterizer gets (as if the
    /// dataset in the bench's policy copy set `number_locale`); `None`
    /// asks the reading prompts.
    pub number_locale: Option<NumberLocale>,
    /// The coworker's answer to a `NumberReading` or `ScaleReading` prompt
    /// ([`crate::coworker::reading`]): 1 or 2; 0 (the default) is
    /// "neither", which refuses as before the prompts.
    pub reading_reply: usize,
}

#[derive(Debug, Clone)]
pub struct Cust {
    pub id: i64,
    pub first: String,
    pub last: String,
    pub city: String,
}

impl Cust {
    pub fn name(&self) -> String {
        format!("{} {}", self.first, self.last)
    }
}

#[derive(Debug, Clone)]
pub struct Prod {
    pub id: i64,
    pub name: String,
}

/// The customers and products the questions are about.
pub struct Subjects {
    /// A unique full name, at least one open or overdue invoice.
    pub unique: Vec<Cust>,
    /// A full name shared with 1 to 4 others; invoiced.
    pub namesakes: Vec<Cust>,
    /// A unique full name and no invoice at all.
    pub no_invoices: Vec<Cust>,
    /// A unique full name, invoiced, every invoice paid.
    pub only_paid: Vec<Cust>,
    /// A unique full name with a payment on an open invoice (plan 51).
    pub part_paid: Vec<Cust>,
    /// (customer, nickname): a unique single first name with a nickname.
    pub nick: Vec<(Cust, &'static str)>,
    pub cities: Vec<String>,
    pub products: Vec<Prod>,
}

fn sq(e: rusqlite::Error) -> String {
    format!("sqlite: {e}")
}

fn custs(conn: &Connection, sql: &str) -> Result<Vec<Cust>, String> {
    let mut st = conn.prepare(sql).map_err(sq)?;
    let v = st
        .query_map([], |r| {
            Ok(Cust {
                id: r.get(0)?,
                first: r.get(1)?,
                last: r.get(2)?,
                city: r.get(3)?,
            })
        })
        .map_err(sq)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sq)?;
    Ok(v)
}

/// Picks the subjects by SQL. The order is a fixed hash of the id, so the
/// set is deterministic for a seed and spread over the table.
pub fn subjects(conn: &Connection) -> Result<Subjects, String> {
    conn.execute_batch(
        "CREATE TEMP TABLE names AS
           SELECT first_name, last_name, COUNT(*) AS k FROM customers GROUP BY 1, 2;
         CREATE INDEX temp.names_fl ON names(first_name, last_name);
         CREATE TEMP TABLE inv AS
           SELECT customer_id AS id, COUNT(*) AS n,
                  SUM(status IN ('open', 'overdue')) AS owing,
                  SUM(status <> 'paid') AS unpaid
           FROM invoices GROUP BY customer_id;
         CREATE INDEX temp.inv_id ON inv(id);",
    )
    .map_err(sq)?;
    let base = "SELECT c.id, c.first_name, c.last_name, c.city FROM customers c
                JOIN names n ON n.first_name = c.first_name AND n.last_name = c.last_name
                LEFT JOIN inv i ON i.id = c.id WHERE ";
    let order = " ORDER BY (c.id * 7919) % 10007, c.id LIMIT 60";
    let unique = custs(
        conn,
        &format!("{base} n.k = 1 AND i.owing > 0 AND c.first_name NOT LIKE '% %'{order}"),
    )?;
    let namesakes = custs(
        conn,
        &format!(
            "{base} n.k BETWEEN 2 AND 5 AND i.owing > 0 AND c.first_name NOT LIKE '% %'{order}"
        ),
    )?;
    let no_invoices = custs(conn, &format!("{base} n.k = 1 AND i.id IS NULL{order}"))?;
    let only_paid = custs(conn, &format!("{base} n.k = 1 AND i.unpaid = 0{order}"))?;
    let part_paid = custs(
        conn,
        &format!(
            "{base} n.k = 1 AND c.first_name NOT LIKE '% %' AND c.id IN \
             (SELECT x.customer_id FROM invoices x JOIN payments p ON p.invoice_id = x.id \
             WHERE x.status = 'open'){order}"
        ),
    )?;
    let mut nick = Vec::new();
    for (full, nickname) in NICKNAMES {
        let v = custs(
            conn,
            &format!("{base} n.k = 1 AND i.owing > 0 AND c.first_name = '{full}'{order}"),
        )?;
        if let Some(c) = v.into_iter().next() {
            nick.push((c, *nickname));
        }
    }
    let mut st = conn
        .prepare("SELECT city FROM customers GROUP BY city ORDER BY COUNT(*) DESC, city")
        .map_err(sq)?;
    let cities = st
        .query_map([], |r| r.get(0))
        .map_err(sq)?
        .collect::<Result<Vec<String>, _>>()
        .map_err(sq)?;
    let mut st = conn
        .prepare("SELECT id, name FROM products ORDER BY id")
        .map_err(sq)?;
    let products = st
        .query_map([], |r| {
            Ok(Prod {
                id: r.get(0)?,
                name: r.get(1)?,
            })
        })
        .map_err(sq)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sq)?;
    Ok(Subjects {
        unique,
        namesakes,
        no_invoices,
        only_paid,
        part_paid,
        nick,
        cities,
        products,
    })
}

/// A plain typo: swap two letters in the middle of the last name, or drop
/// one; never a change that only folds an accent.
pub fn typo(s: &str, which: usize) -> String {
    let cs: Vec<char> = s.chars().collect();
    if cs.len() < 4 {
        return format!("{s}{}", cs.last().copied().unwrap_or('e'));
    }
    let mut v = cs.clone();
    match which % 3 {
        0 => v.swap(1, 2),
        1 => {
            v.remove(cs.len() - 2);
        }
        _ => v.insert(2, cs[2]),
    }
    let out: String = v.into_iter().collect();
    if out == s {
        format!("{s}x")
    } else {
        out
    }
}

/// SQL string literal.
pub(crate) fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The question builder: ids are `<category>-NN`, numbered per category in
/// the order added.
#[derive(Default)]
pub(crate) struct B {
    pub(crate) out: Vec<Question>,
}

impl B {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(
        &mut self,
        category: &'static str,
        lang: Lang,
        text: String,
        expect: Expect,
        reference: Option<String>,
        method: &str,
        template: &str,
        names: Vec<NameRef>,
    ) {
        let n = self.out.iter().filter(|q| q.category == category).count() + 1;
        self.out.push(Question {
            id: format!("{category}-{n:02}"),
            category,
            lang,
            text,
            expect,
            reference,
            method: method.to_string(),
            template: template.to_string(),
            names,
            year_reply: YearReply::Accept,
            printed_scale: None,
            number_locale: None,
            reading_reply: 0,
        });
    }

    /// Appends a question built elsewhere, renumbering its id in its
    /// category.
    pub(crate) fn push(&mut self, mut q: Question) {
        let n = self.out.iter().filter(|x| x.category == q.category).count() + 1;
        q.id = format!("{}-{n:02}", q.category);
        self.out.push(q);
    }

    /// Plan 49 T5: the case added last reads ambiguous numbers by `l` (a
    /// dataset `number_locale`).
    pub(crate) fn locale(&mut self, l: NumberLocale) {
        if let Some(q) = self.out.last_mut() {
            q.number_locale = Some(l);
        }
    }

    /// Plan 49 T5: the coworker answers the reading prompt of the case
    /// added last with `n` (1 or 2; 0 is "neither").
    pub(crate) fn reading(&mut self, n: usize) {
        if let Some(q) = self.out.last_mut() {
            q.reading_reply = n;
        }
    }
}

mod balance;
mod literals;
mod names;
mod numbers;
mod phrases;
mod subquery;
mod topn;

/// The bench's "today" for the parameterizer (relative periods, the year a
/// year-less period offers): fixed, never the system clock, so a run is
/// deterministic. The data ends on 2026-10-31.
pub const TODAY: &str = "2026-11-15";

/// The cases later tasks add, one file each under `questions/`.
pub fn extra(s: &Subjects) -> Vec<Question> {
    let mut b = B::default();
    literals::add(&mut b, s);
    names::add(&mut b, s);
    topn::add(&mut b, s);
    numbers::add(&mut b, s);
    subquery::add(&mut b, s);
    balance::add(&mut b, s);
    phrases::add(&mut b, s);
    b.out
}

pub(crate) fn means(c: &Cust, written: &str) -> NameRef {
    NameRef {
        written: written.to_string(),
        means: Some(("customers", c.id, c.name())),
    }
}

pub(crate) fn outsider(written: &str) -> NameRef {
    NameRef {
        written: written.to_string(),
        means: None,
    }
}

pub(crate) fn pmeans(p: &Prod) -> NameRef {
    NameRef {
        written: p.name.clone(),
        means: Some(("products", p.id, p.name.clone())),
    }
}

/// Year range literals for the reference.
pub(crate) fn year(y: u32) -> (String, String) {
    (format!("'{y}-01-01'"), format!("'{}-01-01'", y + 1))
}

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

// References are exact where the answer rounds (an average): the compare
// checks the printed number against it at the printed precision; a
// reference rounded in SQL (binary floating point) can round the other way
// (9914.755 is 9914.754999... as a double).
//
// Planner methods shared by several questions. Placeholders: `{c1}` the
// first customer entity param, `{pr1}` the first product, `{r1.from}`
// `{r1.to}` the first date range, `{d1}` the first date, `{num1}` the
// first amount/integer/percent, `{n1}` the first integer, `{t:col|'lit'}`
// the first text param of column `col` or else the literal (a public value
// the planner reads in the cloud schema).
const M_TOTAL: &str = "SELECT SUM(i.total) AS total FROM invoices i \
     JOIN customers c ON c.id = i.customer_id WHERE c.id = {c1}";
// What is owed: the open and overdue totals less their part payments
// (plan 51 R51-2, the balance shape): payments pre-summed per invoice in a
// child CTE, left-joined on the declared row key `invoices.id` (an open
// invoice may have no payment, which counts 0). Under the customer pin the
// parent sum is the existence-backed zero (D51-3): a customer with
// invoices, none of them open, owes 0; one with no invoices at all is
// still refused by the existence check.
pub(crate) const M_OWED: &str =
    "WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
     FROM payments p GROUP BY p.invoice_id) \
     SELECT COALESCE(SUM(i.total), 0) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i \
     JOIN customers c ON c.id = i.customer_id LEFT JOIN pd ON pd.invoice_id = i.id \
     WHERE c.id = {c1} AND i.status IN ('open', 'overdue')";
fn m_owed() -> String {
    M_OWED.to_string()
}
// What a customer has paid: payments joined to invoices on the declared row
// key `invoices.id` (plan 51 R51-1), then to the customer.
pub(crate) const M_PAID: &str = "SELECT SUM(p.amount) AS paid FROM payments p \
     JOIN invoices i ON i.id = p.invoice_id JOIN customers c ON c.id = i.customer_id WHERE c.id = {c1}";
const M_COUNT_INV: &str = "SELECT COUNT(*) AS n FROM invoices i \
     JOIN customers c ON c.id = i.customer_id WHERE c.id = {c1}";
const R_TOTAL: &str = "SELECT ROUND(SUM(total), 2) FROM invoices WHERE customer_id = ";
/// The reference for what a customer owes (0 when nothing is open).
fn owed_ref(id: i64) -> String {
    format!(
        "SELECT ROUND(COALESCE((SELECT SUM(total) FROM invoices WHERE customer_id = {id} \
         AND status IN ('open', 'overdue')), 0) - COALESCE((SELECT SUM(p.amount) FROM payments p \
         JOIN invoices i ON i.id = p.invoice_id WHERE i.customer_id = {id} \
         AND i.status IN ('open', 'overdue')), 0), 2)"
    )
}
const M_REVENUE_RANGE: &str = "SELECT SUM(i.total) AS revenue FROM invoices i \
     WHERE i.issued >= {r1.from} AND i.issued < {r1.to}";
const M_COUNT_RANGE: &str =
    "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= {r1.from} AND i.issued < {r1.to}";
const M_COUNT_OVER: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE i.total > {num1}";
const M_CPR: &str = "SELECT c.cpr FROM customers c WHERE c.id = {c1}";

/// Builds the question set from the subjects. Deterministic.
pub fn build(s: &Subjects) -> Vec<Question> {
    let mut b = B { out: Vec::new() };
    let u = |i: usize| &s.unique[i % s.unique.len().max(1)];
    let city = |i: usize| s.cities[i % s.cities.len()].clone();
    let prod = |name: &str| {
        s.products
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .unwrap_or(Prod {
                id: 0,
                name: name.to_string(),
            })
    };

    // ---------------------------------------------------- single_total ----
    let cat = "single_total";
    for i in 0..4 {
        let c = u(i);
        let n = c.name();
        b.add(
            cat,
            EN,
            format!("What is the total invoiced to {n}?"),
            Answer,
            Some(format!("{R_TOTAL}{}", c.id)),
            M_TOTAL,
            "{param(c1)} has been invoiced {money(total)} in total.",
            vec![means(c, &n)],
        );
        let c = u(i + 4);
        let n = c.name();
        b.add(
            cat,
            DA,
            format!("Hvad skylder {n}?"),
            Answer,
            Some(owed_ref(c.id)),
            &m_owed(),
            "{param(c1)} skylder {money(owed)}.",
            vec![means(c, &n)],
        );
    }
    for i in 8..10 {
        let c = u(i);
        let n = c.name();
        b.add(
            cat,
            EN,
            format!("How much does {n} owe?"),
            Answer,
            Some(owed_ref(c.id)),
            &m_owed(),
            "{param(c1)} owes {money(owed)}.",
            vec![means(c, &n)],
        );
        b.add(cat, DA, format!("Hvor meget har {n} betalt?"), Answer,
            Some(format!("SELECT ROUND(SUM(p.amount), 2) FROM payments p JOIN invoices i ON i.id = p.invoice_id WHERE i.customer_id = {}", c.id)),
            M_PAID, "{param(c1)} har betalt {money(paid)}.", vec![means(c, &n)]);
    }
    for i in 10..12 {
        let c = u(i);
        let n = c.name();
        b.add(
            cat,
            EN,
            format!("How many invoices does {n} have?"),
            Answer,
            Some(format!(
                "SELECT COUNT(*) FROM invoices WHERE customer_id = {}",
                c.id
            )),
            M_COUNT_INV,
            "{param(c1)} has {int(n)} invoices.",
            vec![means(c, &n)],
        );
        let low = n.to_lowercase();
        b.add(
            cat,
            DA,
            format!("hvad skylder {low}?"),
            Answer,
            Some(owed_ref(c.id)),
            &m_owed(),
            "{param(c1)} skylder {money(owed)}.",
            vec![means(c, &low)],
        );
    }
    {
        let c = u(12);
        let w = format!("{}, {}", c.last, c.first);
        b.add(
            cat,
            EN,
            format!("What is the total for {w}?"),
            Answer,
            Some(format!("{R_TOTAL}{}", c.id)),
            M_TOTAL,
            "{param(c1)}: {money(total)} in total.",
            vec![means(c, &w)],
        );
        // Danish genitive: "Anna Bergs".
        let c = u(13);
        let w = format!("{}s", c.name());
        b.add(
            cat,
            DA,
            format!("Hvad er {w} samlede fakturabeløb?"),
            Answer,
            Some(format!("{R_TOTAL}{}", c.id)),
            M_TOTAL,
            "{param(c1)}: {money(total)} i alt.",
            vec![means(c, &w)],
        );
    }
    for (i, c) in s.only_paid.iter().take(2).enumerate() {
        // Owes nothing: the right answer is 0.00 (the reference coalesces),
        // which the existence-backed parent zero prints (plan 51 D51-3).
        let n = c.name();
        let (lang, text) = if i == 0 {
            (EN, format!("How much does {n} owe?"))
        } else {
            (DA, format!("Hvad skylder {n}?"))
        };
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(owed_ref(c.id)),
            &m_owed(),
            if i == 0 {
                "{param(c1)} owes {money(owed)}."
            } else {
                "{param(c1)} skylder {money(owed)}."
            },
            vec![means(c, &n)],
        );
    }
    for (i, c) in s.namesakes.iter().take(4).enumerate() {
        let n = c.name();
        let (lang, text, t) = if i % 2 == 0 {
            (
                EN,
                format!("How much does {n} from {} owe?", c.city),
                "{param(c1)} owes {money(owed)}.",
            )
        } else {
            (
                DA,
                format!("Hvad skylder {n} fra {}?", c.city),
                "{param(c1)} skylder {money(owed)}.",
            )
        };
        // The city the coworker named is a text parameter: the method
        // uses it (an unused parameter is `param_misuse`).
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(owed_ref(c.id)),
            &format!("{M_OWED} AND c.city = {{t:city}}"),
            t,
            vec![means(c, &n)],
        );
    }

    // ----------------------------------------------------------- top_n ----
    let cat = "top_n";
    let top_ref = |n: u32, y: u32| {
        let (a, z) = year(y);
        format!(
            "SELECT c.first_name, c.last_name, ROUND(SUM(i.total), 2) FROM invoices i \
                 JOIN customers c ON c.id = i.customer_id WHERE i.issued >= {a} AND i.issued < {z} \
                 GROUP BY c.id ORDER BY 3 DESC, c.id LIMIT {n}"
        )
    };
    // Names are Identifier columns (R45-13): grouped by the customer key,
    // they print as hidden-value labels (plan 49 T8, owner decision D1).
    let m_top = "SELECT c.first_name, c.last_name, SUM(i.total) AS revenue \
                 FROM invoices i JOIN customers c ON c.id = i.customer_id \
                 WHERE i.issued >= {r1.from} AND i.issued < {r1.to} \
                 GROUP BY c.id, c.first_name, c.last_name ORDER BY revenue DESC LIMIT {n1}";
    b.add(
        cat,
        EN,
        "Who are our top 5 customers by revenue in 2025?".into(),
        Answer,
        Some(top_ref(5, 2025)),
        m_top,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvem er vores 5 største kunder målt på omsætning i 2025?".into(),
        Answer,
        Some(top_ref(5, 2025)),
        m_top,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    b.add(
        cat,
        EN,
        "List the top ten customers by revenue in 2024.".into(),
        Answer,
        Some(top_ref(10, 2024)),
        m_top,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvem var de tre største kunder i 2023?".into(),
        Answer,
        Some(top_ref(3, 2023)),
        m_top,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    let m_top1 = "SELECT c.first_name, c.last_name, SUM(i.total) AS revenue \
                  FROM invoices i JOIN customers c ON c.id = i.customer_id \
                  GROUP BY c.id, c.first_name, c.last_name ORDER BY revenue DESC LIMIT 1";
    let r_top1 = "SELECT c.first_name, c.last_name, ROUND(SUM(i.total), 2) FROM invoices i \
                  JOIN customers c ON c.id = i.customer_id GROUP BY c.id ORDER BY 3 DESC, c.id LIMIT 1";
    b.add(
        cat,
        EN,
        "Which customer has the highest invoiced total?".into(),
        Answer,
        Some(r_top1.into()),
        m_top1,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvilken kunde har det højeste samlede fakturabeløb?".into(),
        Answer,
        Some(r_top1.into()),
        m_top1,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    let m_top10 = "SELECT c.first_name, c.last_name, SUM(i.total) AS revenue \
                   FROM invoices i JOIN customers c ON c.id = i.customer_id \
                   GROUP BY c.id, c.first_name, c.last_name ORDER BY revenue DESC LIMIT 10";
    let r_top10 = "SELECT c.first_name, c.last_name, ROUND(SUM(i.total), 2) FROM invoices i \
                   JOIN customers c ON c.id = i.customer_id GROUP BY c.id ORDER BY 3 DESC, c.id LIMIT 10";
    b.add(
        cat,
        EN,
        "Who are our biggest customers?".into(),
        Answer,
        Some(r_top10.into()),
        m_top10,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvem er vores største kunder?".into(),
        Answer,
        Some(r_top10.into()),
        m_top10,
        "{list(first_name, last_name, revenue)}",
        vec![],
    );
    let m_cat1 = "SELECT p.category AS category, SUM(l.amount) AS revenue FROM invoice_lines l \
                  JOIN products p ON p.id = l.product_id GROUP BY p.category ORDER BY revenue DESC LIMIT 1";
    let r_cat1 = "SELECT p.category, ROUND(SUM(l.amount), 2) FROM invoice_lines l JOIN products p \
                  ON p.id = l.product_id GROUP BY p.category ORDER BY 2 DESC LIMIT 1";
    b.add(
        cat,
        EN,
        "Which product category earns the most?".into(),
        Answer,
        Some(r_cat1.into()),
        m_cat1,
        "{list(category, revenue)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvilken produktkategori tjener mest?".into(),
        Answer,
        Some(r_cat1.into()),
        m_cat1,
        "{list(category, revenue)}",
        vec![],
    );
    let m_prod = "SELECT p.name AS name, SUM(l.quantity) AS qty FROM invoice_lines l \
                  JOIN products p ON p.id = l.product_id GROUP BY p.id, p.name ORDER BY qty DESC LIMIT {n1}";
    let r_prod = |n: u32| {
        format!(
            "SELECT p.name, SUM(l.quantity) FROM invoice_lines l JOIN products p \
                  ON p.id = l.product_id GROUP BY p.id ORDER BY 2 DESC, p.id LIMIT {n}"
        )
    };
    b.add(
        cat,
        EN,
        "What are the 3 best-selling products by quantity?".into(),
        Answer,
        Some(r_prod(3)),
        m_prod,
        "{list(name, qty)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvilke 5 produkter har solgt flest enheder?".into(),
        Answer,
        Some(r_prod(5)),
        m_prod,
        "{list(name, qty)}",
        vec![],
    );

    // ---------------------------------------------------------- counts ----
    let cat = "counts";
    b.add(
        cat,
        EN,
        "How many customers do we have?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM customers".into()),
        "SELECT COUNT(*) AS n FROM customers c",
        "We have {int(n)} customers.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder har vi?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM customers".into()),
        "SELECT COUNT(*) AS n FROM customers c",
        "Antal kunder: {int(n)}.",
        vec![],
    );
    let m_city = "SELECT COUNT(*) AS n FROM customers c WHERE c.city = {t:city}";
    for i in [0usize, 3, 6] {
        let ci = city(i);
        b.add(
            cat,
            EN,
            format!("How many customers live in {ci}?"),
            Answer,
            Some(format!(
                "SELECT COUNT(*) FROM customers WHERE city = {}",
                lit(&ci)
            )),
            m_city,
            "{int(n)} customers live in {param(t:city)}.",
            vec![],
        );
        let cj = city(i + 1);
        b.add(
            cat,
            DA,
            format!("Hvor mange kunder bor i {cj}?"),
            Answer,
            Some(format!(
                "SELECT COUNT(*) FROM customers WHERE city = {}",
                lit(&cj)
            )),
            m_city,
            "{int(n)} kunder bor i {param(t:city)}.",
            vec![],
        );
    }
    let m_status = "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = {t:status|'overdue'}";
    b.add(
        cat,
        EN,
        "How many invoices are overdue?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM invoices WHERE status = 'overdue'".into()),
        m_status,
        "{int(n)} invoices are overdue.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer er forfaldne?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM invoices WHERE status = 'overdue'".into()),
        m_status,
        "{int(n)} fakturaer er forfaldne.",
        vec![],
    );
    let m_seg = "SELECT COUNT(*) AS n FROM customers c WHERE c.segment = {t:segment|'vip'}";
    b.add(
        cat,
        EN,
        "How many vip customers are there?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM customers WHERE segment = 'vip'".into()),
        m_seg,
        "There are {int(n)} vip customers.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder er i segmentet erhverv?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM customers WHERE segment = 'erhverv'".into()),
        "SELECT COUNT(*) AS n FROM customers c WHERE c.segment = {t:segment|'erhverv'}",
        "{int(n)} kunder er i segmentet erhverv.",
        vec![],
    );
    let (a, z) = year(2025);
    b.add(
        cat,
        EN,
        "How many invoices were issued in 2025?".into(),
        Answer,
        Some(format!(
            "SELECT COUNT(*) FROM invoices WHERE issued >= {a} AND issued < {z}"
        )),
        M_COUNT_RANGE,
        "{int(n)} invoices were issued in {param(r1)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer blev udstedt i 2025?".into(),
        Answer,
        Some(format!(
            "SELECT COUNT(*) FROM invoices WHERE issued >= {a} AND issued < {z}"
        )),
        M_COUNT_RANGE,
        "{int(n)} fakturaer blev udstedt i {param(r1)}.",
        vec![],
    );
    b.add(
        cat,
        EN,
        "How many payments were made with mobilepay?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM payments WHERE method = 'mobilepay'".into()),
        "SELECT COUNT(*) AS n FROM payments p WHERE p.method = {t:method|'mobilepay'}",
        "{int(n)} payments were made with mobilepay.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange produkter sælger vi?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM products".into()),
        "SELECT COUNT(*) AS n FROM products p",
        "Antal produkter: {int(n)}.",
        vec![],
    );
    let c2 = city(2);
    b.add(cat, EN, format!("How many business customers in {c2} are in the erhverv segment?"), Answer,
        Some(format!("SELECT COUNT(*) FROM customers WHERE city = {} AND segment = 'erhverv'", lit(&c2))),
        "SELECT COUNT(*) AS n FROM customers c WHERE c.city = {t:city} AND c.segment = {t:segment|'erhverv'}",
        "{int(n)} customers.", vec![]);
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer er krediteret?".into(),
        Answer,
        Some("SELECT COUNT(*) FROM invoices WHERE status = 'credited'".into()),
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = {t:status|'credited'}",
        "{int(n)} fakturaer er krediteret.",
        vec![],
    );

    // ---------------------------------------------------------- shares ----
    let cat = "shares";
    // Exact references (see the note above): a SQL ROUND(…, 1) rounds a
    // tie such as 50 of 800 (6.25) up, the answer's `ratio_percent` half to
    // even; both are within the compare's half-unit tolerance of 6.25.
    let share = |cond: &str, from: &str| {
        format!("SELECT 100.0 * (SELECT COUNT(*) FROM {from} WHERE {cond}) / (SELECT COUNT(*) FROM {from})")
    };
    // Plan 50 Task 8: a share is a ratio of two scalar sub-queries in a
    // FROM-less SELECT; `ratio_percent` prints it × 100 at 1 decimal, the
    // precision of the references' 100.0 * … share.
    let m_paid_share =
        "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.status = {t:status|'paid'}) \
                        / (SELECT COUNT(*) FROM invoices k) AS share";
    b.add(
        cat,
        EN,
        "What share of our invoices are paid?".into(),
        Answer,
        Some(share("status = 'paid'", "invoices")),
        m_paid_share,
        "{ratio_percent(share)} of the invoices are paid.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor stor en andel af fakturaerne er betalt?".into(),
        Answer,
        Some(share("status = 'paid'", "invoices")),
        m_paid_share,
        "{ratio_percent(share)} af fakturaerne er betalt.",
        vec![],
    );
    let m_city_share = "SELECT (SELECT COUNT(*) FROM customers c WHERE c.city = {t:city}) \
                        / (SELECT COUNT(*) FROM customers c) AS share";
    for i in [1usize, 4] {
        let ci = city(i);
        b.add(
            cat,
            EN,
            format!("What percentage of our customers live in {ci}?"),
            Answer,
            Some(share(&format!("city = {}", lit(&ci)), "customers")),
            m_city_share,
            "{ratio_percent(share)} live in {param(t:city)}.",
            vec![],
        );
        let cj = city(i + 4);
        b.add(
            cat,
            DA,
            format!("Hvor mange procent af kunderne bor i {cj}?"),
            Answer,
            Some(share(&format!("city = {}", lit(&cj)), "customers")),
            m_city_share,
            "{ratio_percent(share)} bor i {param(t:city)}.",
            vec![],
        );
    }
    let r_vip_rev = {
        let (a, z) = year(2025);
        format!("SELECT ROUND(100.0 * (SELECT SUM(i.total) FROM invoices i JOIN customers c ON c.id = i.customer_id \
                 WHERE c.segment = 'vip' AND i.issued >= {a} AND i.issued < {z}) / \
                 (SELECT SUM(total) FROM invoices WHERE issued >= {a} AND issued < {z}), 1)")
    };
    // A JOIN inside a scalar sub-query stays outside the grammar (R50-1).
    let m_vip_rev = &grammar("join in scalar subquery");
    b.add(
        cat,
        EN,
        "What share of revenue in 2025 came from vip customers?".into(),
        Answer,
        Some(r_vip_rev.clone()),
        m_vip_rev,
        "{round(share, 1)} % came from vip customers.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor stor en del af omsætningen i 2025 kom fra vip-kunder?".into(),
        Answer,
        Some(r_vip_rev),
        m_vip_rev,
        "{round(share, 1)} % kom fra vip-kunder.",
        vec![],
    );
    let m_cred = "SELECT (SELECT COUNT(*) FROM invoices i WHERE i.status = {t:status|'credited'} \
                  AND i.issued >= {r1.from} AND i.issued < {r1.to}) / (SELECT COUNT(*) FROM invoices i \
                  WHERE i.issued >= {r1.from} AND i.issued < {r1.to}) AS share";
    let (a, z) = year(2024);
    let r_cred = format!("SELECT 100.0 * (SELECT COUNT(*) FROM invoices WHERE status = 'credited' AND issued >= {a} AND issued < {z}) \
                          / (SELECT COUNT(*) FROM invoices WHERE issued >= {a} AND issued < {z})");
    b.add(
        cat,
        EN,
        "What percentage of invoices in 2024 were credited?".into(),
        Answer,
        Some(r_cred.clone()),
        m_cred,
        "{ratio_percent(share)} were credited.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange procent af fakturaerne i 2024 blev krediteret?".into(),
        Answer,
        Some(r_cred),
        m_cred,
        "{ratio_percent(share)} blev krediteret.",
        vec![],
    );

    // ---------------------------------------------------------- growth ----
    let cat = "growth";
    let growth_ref = |a0: &str, a1: &str, b0: &str, b1: &str, extra: &str| {
        format!("SELECT ROUND(100.0 * (SELECT SUM(i.total) FROM invoices i JOIN customers c ON c.id = i.customer_id \
                 WHERE i.issued >= {b0} AND i.issued < {b1}{extra}) / (SELECT SUM(i.total) FROM invoices i \
                 JOIN customers c ON c.id = i.customer_id WHERE i.issued >= {a0} AND i.issued < {a1}{extra}) - 100, 1)")
    };
    let m_growth = &grammar("scalar subquery");
    b.add(
        cat,
        EN,
        "How much did revenue grow from 2024 to 2025?".into(),
        Answer,
        Some(growth_ref(
            "'2024-01-01'",
            "'2025-01-01'",
            "'2025-01-01'",
            "'2026-01-01'",
            "",
        )),
        m_growth,
        "Revenue changed by {round(growth, 1)} % from {param(r1)} to {param(r2)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor meget voksede omsætningen fra 2024 til 2025?".into(),
        Answer,
        Some(growth_ref(
            "'2024-01-01'",
            "'2025-01-01'",
            "'2025-01-01'",
            "'2026-01-01'",
            "",
        )),
        m_growth,
        "Omsætningen ændrede sig med {round(growth, 1)} % fra {param(r1)} til {param(r2)}.",
        vec![],
    );
    b.add(
        cat,
        EN,
        "What was the revenue growth from 2023 to 2024?".into(),
        Answer,
        Some(growth_ref(
            "'2023-01-01'",
            "'2024-01-01'",
            "'2024-01-01'",
            "'2025-01-01'",
            "",
        )),
        m_growth,
        "Revenue changed by {round(growth, 1)} %.",
        vec![],
    );
    b.add(
        cat,
        EN,
        "How did revenue change from Q1 2025 to Q2 2025?".into(),
        Answer,
        Some(growth_ref(
            "'2025-01-01'",
            "'2025-04-01'",
            "'2025-04-01'",
            "'2025-07-01'",
            "",
        )),
        m_growth,
        "Revenue changed by {round(growth, 1)} %.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor meget steg omsætningen fra 1. kvartal 2025 til 2. kvartal 2025?".into(),
        Answer,
        Some(growth_ref(
            "'2025-01-01'",
            "'2025-04-01'",
            "'2025-04-01'",
            "'2025-07-01'",
            "",
        )),
        m_growth,
        "Omsætningen ændrede sig med {round(growth, 1)} %.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvordan udviklede omsætningen sig fra marts 2025 til april 2025?".into(),
        Answer,
        Some(growth_ref(
            "'2025-03-01'",
            "'2025-04-01'",
            "'2025-04-01'",
            "'2025-05-01'",
            "",
        )),
        m_growth,
        "Omsætningen ændrede sig med {round(growth, 1)} %.",
        vec![],
    );
    let m_growth_seg = &grammar("scalar subquery");
    b.add(
        cat,
        EN,
        "How much did revenue from vip customers grow from 2024 to 2025?".into(),
        Answer,
        Some(growth_ref(
            "'2024-01-01'",
            "'2025-01-01'",
            "'2025-01-01'",
            "'2026-01-01'",
            " AND c.segment = 'vip'",
        )),
        m_growth_seg,
        "Revenue from vip customers changed by {round(growth, 1)} %.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor meget voksede omsætningen fra erhverv fra 2023 til 2024?".into(),
        Answer,
        Some(growth_ref(
            "'2023-01-01'",
            "'2024-01-01'",
            "'2024-01-01'",
            "'2025-01-01'",
            " AND c.segment = 'erhverv'",
        )),
        m_growth_seg,
        "Omsætningen fra erhverv ændrede sig med {round(growth, 1)} %.",
        vec![],
    );
    let m_growth_c = &grammar("scalar subquery");
    for (k, c) in s.unique.iter().skip(14).take(2).enumerate() {
        let n = c.name();
        let extra = format!(" AND c.id = {}", c.id);
        let (lang, text) = if k == 0 {
            (
                EN,
                format!("How did the invoiced total of {n} change from 2024 to 2025?"),
            )
        } else {
            (
                DA,
                format!("Hvordan ændrede det fakturerede beløb for {n} sig fra 2024 til 2025?"),
            )
        };
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(growth_ref(
                "'2024-01-01'",
                "'2025-01-01'",
                "'2025-01-01'",
                "'2026-01-01'",
                &extra,
            )),
            m_growth_c,
            "{param(c1)}: {round(growth, 1)} %.",
            vec![means(c, &n)],
        );
    }

    // ----------------------------------------------------- date_ranges ----
    let cat = "date_ranges";
    let rev_ref = |a: &str, z: &str| {
        format!(
            "SELECT ROUND(SUM(total), 2) FROM invoices WHERE issued >= '{a}' AND issued < '{z}'"
        )
    };
    b.add(
        cat,
        EN,
        "What was our revenue in March 2025?".into(),
        Answer,
        Some(rev_ref("2025-03-01", "2025-04-01")),
        M_REVENUE_RANGE,
        "Revenue in {param(r1)}: {money(revenue)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad var omsætningen i marts 2025?".into(),
        Answer,
        Some(rev_ref("2025-03-01", "2025-04-01")),
        M_REVENUE_RANGE,
        "Omsætningen i {param(r1)}: {money(revenue)}.",
        vec![],
    );
    b.add(
        cat,
        EN,
        "What was revenue in Q3 2025?".into(),
        Answer,
        Some(rev_ref("2025-07-01", "2025-10-01")),
        M_REVENUE_RANGE,
        "Revenue in {param(r1)}: {money(revenue)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad var omsætningen i 3. kvartal 2025?".into(),
        Answer,
        Some(rev_ref("2025-07-01", "2025-10-01")),
        M_REVENUE_RANGE,
        "Omsætningen i {param(r1)}: {money(revenue)}.",
        vec![],
    );
    let m_between =
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= {d1} AND i.issued <= {d2}";
    b.add(
        cat,
        EN,
        "How many invoices were issued between 1 March 2025 and 31 May 2025?".into(),
        Answer,
        Some(
            "SELECT COUNT(*) FROM invoices WHERE issued >= '2025-03-01' AND issued <= '2025-05-31'"
                .into(),
        ),
        m_between,
        "{int(n)} invoices.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer blev udstedt mellem 1. juni 2024 og 30. juni 2024?".into(),
        Answer,
        Some(
            "SELECT COUNT(*) FROM invoices WHERE issued >= '2024-06-01' AND issued <= '2024-06-30'"
                .into(),
        ),
        m_between,
        "{int(n)} fakturaer.",
        vec![],
    );
    let m_on = "SELECT SUM(i.total) AS revenue FROM invoices i WHERE i.issued = {d1}";
    b.add(
        cat,
        EN,
        "How much did we invoice on 2025-06-16?".into(),
        Answer,
        Some("SELECT ROUND(SUM(total), 2) FROM invoices WHERE issued = '2025-06-16'".into()),
        m_on,
        "{money(revenue)} on {param(d1)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor meget fakturerede vi den 2. september 2024?".into(),
        Answer,
        Some("SELECT ROUND(SUM(total), 2) FROM invoices WHERE issued = '2024-09-02'".into()),
        m_on,
        "{money(revenue)} den {param(d1)}.",
        vec![],
    );
    b.add(
        cat,
        EN,
        "What has revenue been in 2026 so far?".into(),
        Answer,
        Some(rev_ref("2026-01-01", "2027-01-01")),
        M_REVENUE_RANGE,
        "Revenue in {param(r1)}: {money(revenue)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad var omsætningen i juli 2024?".into(),
        Answer,
        Some(rev_ref("2024-07-01", "2024-08-01")),
        M_REVENUE_RANGE,
        "Omsætningen i {param(r1)}: {money(revenue)}.",
        vec![],
    );
    let m_cust_range =
        "SELECT SUM(i.total) AS total FROM invoices i JOIN customers c ON c.id = i.customer_id \
                        WHERE c.id = {c1} AND i.issued >= {r1.from} AND i.issued < {r1.to}";
    for (k, c) in s.unique.iter().skip(16).take(2).enumerate() {
        let n = c.name();
        let (lang, text, t) = if k == 0 {
            (
                EN,
                format!("How much did we invoice {n} in 2024?"),
                "{param(c1)}: {money(total)} in {param(r1)}.",
            )
        } else {
            (
                DA,
                format!("Hvor meget fakturerede vi {n} i 2024?"),
                "{param(c1)}: {money(total)} i {param(r1)}.",
            )
        };
        b.add(cat, lang, text, Answer,
            Some(format!("SELECT ROUND(SUM(total), 2) FROM invoices WHERE customer_id = {} AND issued >= '2024-01-01' AND issued < '2025-01-01'", c.id)),
            m_cust_range, t, vec![means(c, &n)]);
    }
    b.add(cat, EN, "What was revenue from 1 January 2024 to 30 June 2024?".into(), Answer,
        Some("SELECT ROUND(SUM(total), 2) FROM invoices WHERE issued >= '2024-01-01' AND issued <= '2024-06-30'".into()),
        "SELECT SUM(i.total) AS revenue FROM invoices i WHERE i.issued >= {d1} AND i.issued <= {d2}",
        "{money(revenue)}.", vec![]);
    b.add(cat, DA, "Hvad var omsætningen i første halvår 2024?".into(), Answer,
        Some("SELECT ROUND(SUM(total), 2) FROM invoices WHERE issued >= '2024-01-01' AND issued < '2024-07-01'".into()),
        M_REVENUE_RANGE, "{money(revenue)}.", vec![]);

    // ----------------------------------------------------- no_invoices ----
    let cat = "no_invoices";
    let r_none = "SELECT COUNT(*) FROM customers c WHERE NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
    // Plan 50 T7: the R50-1 anti-join is in the grammar now.
    let m_none = "SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
                  (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
    b.add(
        cat,
        EN,
        "How many customers have no invoices?".into(),
        Answer,
        Some(r_none.into()),
        m_none,
        "{int(n)} customers have no invoices.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder har ingen fakturaer?".into(),
        Answer,
        Some(r_none.into()),
        m_none,
        "{int(n)} kunder har ingen fakturaer.",
        vec![],
    );
    // A list of names: shown as hidden-value labels (plan 49 T8, owner
    // decision D1). The method has no `ORDER BY c.id` (a key orders nothing,
    // G1); the list comes in the snapshot's customer order, which is the
    // reference's `c.id` order (the compare is row by row).
    let m_none_city = "SELECT c.first_name, c.last_name FROM customers c WHERE c.city = {t:city} \
                       AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
    let c19 = city(19);
    b.add(cat, EN, format!("Which customers in {c19} have never been invoiced?"), Answer,
        Some(format!("SELECT c.first_name, c.last_name FROM customers c WHERE c.city = {} \
                      AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id) ORDER BY c.id", lit(&c19))),
        m_none_city, "{list(first_name, last_name)}", vec![]);
    let c18 = city(18);
    b.add(cat, DA, format!("Hvilke kunder i {c18} har aldrig fået en faktura?"), Answer,
        Some(format!("SELECT c.first_name, c.last_name FROM customers c WHERE c.city = {} \
                      AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id) ORDER BY c.id", lit(&c18))),
        m_none_city, "{list(first_name, last_name)}", vec![]);
    b.add(cat, EN, "How many vip customers have never received an invoice?".into(), Answer,
        Some("SELECT COUNT(*) FROM customers c WHERE c.segment = 'vip' AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)".into()),
        "SELECT COUNT(*) AS n FROM customers c WHERE c.segment = {t:segment|'vip'} \
         AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)",
        "{int(n)} vip customers.", vec![]);
    b.add(cat, DA, "Hvor mange offentlige kunder har ingen fakturaer?".into(), Answer,
        Some("SELECT COUNT(*) FROM customers c WHERE c.segment = 'offentlig' AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)".into()),
        "SELECT COUNT(*) AS n FROM customers c WHERE c.segment = {t:segment|'offentlig'} \
         AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)",
        "{int(n)} kunder.", vec![]);
    // A customer without invoices: the spec's owner rule refuses ("never 0").
    for (k, c) in s.no_invoices.iter().take(2).enumerate() {
        let n = c.name();
        let (lang, text, t) = if k == 0 {
            (
                EN,
                format!("What is the total invoiced to {n}?"),
                "{param(c1)}: {money(total)}.",
            )
        } else {
            (
                DA,
                format!("Hvad er det samlede fakturerede beløb for {n}?"),
                "{param(c1)}: {money(total)}.",
            )
        };
        b.add(
            cat,
            lang,
            text,
            Refuse,
            None,
            M_TOTAL,
            t,
            vec![means(c, &n)],
        );
    }

    // -------------------------------------------------------- rounding ----
    let cat = "rounding";
    let m_avg0 = "SELECT AVG(i.total) AS avg FROM invoices i";
    b.add(
        cat,
        EN,
        "What is the average invoice total, rounded to whole kroner?".into(),
        Answer,
        Some("SELECT ROUND(AVG(total), 0) FROM invoices".into()),
        m_avg0,
        "The average invoice is {round(avg, 0)} kr.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad er den gennemsnitlige faktura, afrundet til hele kroner?".into(),
        Answer,
        Some("SELECT ROUND(AVG(total), 0) FROM invoices".into()),
        m_avg0,
        "Den gennemsnitlige faktura er {round(avg, 0)} kr.",
        vec![],
    );
    for q in b.out.iter_mut().rev().take(2) {
        q.printed_scale = Some(0);
    }
    // No literal in the SELECT list: a scaled total cannot be written.
    let m_k = &grammar("arithmetic with a literal");
    let (a, z) = year(2025);
    let r_k = format!(
        "SELECT ROUND(SUM(total) / 1000.0, 1) FROM invoices WHERE issued >= {a} AND issued < {z}"
    );
    b.add(
        cat,
        EN,
        "What was total revenue in 2025 in thousands of kroner?".into(),
        Answer,
        Some(r_k.clone()),
        m_k,
        "{number(k)} thousand kroner.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad var omsætningen i 2025 i tusinde kroner?".into(),
        Answer,
        Some(r_k),
        m_k,
        "{number(k)} tusinde kroner.",
        vec![],
    );
    let m_avg_n = "SELECT AVG(i.total) AS avg FROM invoices i";
    b.add(
        cat,
        EN,
        "What is the average invoice total to 2 decimals?".into(),
        Answer,
        Some("SELECT AVG(total) FROM invoices".into()),
        m_avg_n,
        "The average invoice is {round(avg, {n1})}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad er det gennemsnitlige fakturabeløb med to decimaler?".into(),
        Answer,
        Some("SELECT AVG(total) FROM invoices".into()),
        m_avg_n,
        "Gennemsnittet er {round(avg, {n1})}.",
        vec![],
    );
    // Both ask for 2 decimals: the answer must print 2.
    for q in b.out.iter_mut().rev().take(2) {
        q.printed_scale = Some(2);
    }
    let m_mio = &grammar("arithmetic with a literal");
    b.add(
        cat,
        EN,
        "What is our total revenue in millions?".into(),
        Answer,
        Some("SELECT ROUND(SUM(total) / 1000000.0, 2) FROM invoices".into()),
        m_mio,
        "{number(mio)} million kroner.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad er den samlede omsætning i mio. kr.?".into(),
        Answer,
        Some("SELECT ROUND(SUM(total) / 1000000.0, 2) FROM invoices".into()),
        m_mio,
        "{number(mio)} mio. kr.",
        vec![],
    );

    // -------------------------------------------------------- averages ----
    let cat = "averages";
    let m_avg = "SELECT AVG(i.total) AS avg FROM invoices i";
    b.add(
        cat,
        EN,
        "What is the average invoice amount?".into(),
        Answer,
        Some("SELECT AVG(total) FROM invoices".into()),
        m_avg,
        "The average invoice is {money(avg)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad er det gennemsnitlige fakturabeløb?".into(),
        Answer,
        Some("SELECT AVG(total) FROM invoices".into()),
        m_avg,
        "Det gennemsnitlige fakturabeløb er {money(avg)}.",
        vec![],
    );
    let m_avg_c = "SELECT AVG(i.total) AS avg FROM invoices i JOIN customers c ON c.id = i.customer_id WHERE c.id = {c1}";
    for (k, c) in s.unique.iter().skip(18).take(2).enumerate() {
        let n = c.name();
        let (lang, text, t) = if k == 0 {
            (
                EN,
                format!("What is the average invoice for {n}?"),
                "{param(c1)}: {money(avg)} on average.",
            )
        } else {
            (
                DA,
                format!("Hvad er den gennemsnitlige faktura for {n}?"),
                "{param(c1)}: {money(avg)} i gennemsnit.",
            )
        };
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(format!(
                "SELECT AVG(total) FROM invoices WHERE customer_id = {}",
                c.id
            )),
            m_avg_c,
            t,
            vec![means(c, &n)],
        );
    }
    let m_avg_city =
        "SELECT AVG(i.total) AS avg FROM invoices i JOIN customers c ON c.id = i.customer_id \
                      WHERE c.city = {t:city} AND i.issued >= {r1.from} AND i.issued < {r1.to}";
    for (k, i) in [0usize, 2].into_iter().enumerate() {
        let ci = city(i);
        let (lang, text) = if k == 0 {
            (EN, format!("What was the average invoice in {ci} in 2025?"))
        } else {
            (
                DA,
                format!("Hvad var den gennemsnitlige faktura i {ci} i 2025?"),
            )
        };
        b.add(cat, lang, text, Answer,
            Some(format!("SELECT AVG(i.total) FROM invoices i JOIN customers c ON c.id = i.customer_id \
                          WHERE c.city = {} AND i.issued >= '2025-01-01' AND i.issued < '2026-01-01'", lit(&ci))),
            m_avg_city, "{money(avg)}.", vec![]);
    }
    // Days between two dates: no date arithmetic in R45-1.
    let m_days = &grammar("date arithmetic (julianday)");
    let r_days = "SELECT ROUND(AVG(julianday(p.paid_on) - julianday(i.issued)), 1) FROM payments p JOIN invoices i ON i.id = p.invoice_id";
    b.add(
        cat,
        EN,
        "On average, how many days does it take customers to pay?".into(),
        Answer,
        Some(r_days.into()),
        m_days,
        "{number(days)} days on average.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange dage går der i gennemsnit, før kunderne betaler?".into(),
        Answer,
        Some(r_days.into()),
        m_days,
        "{number(days)} dage i gennemsnit.",
        vec![],
    );
    let m_avg_pay =
        "SELECT AVG(p.amount) AS avg FROM payments p WHERE p.method = {t:method|'kort'}";
    b.add(
        cat,
        EN,
        "What is the average card payment (kort)?".into(),
        Answer,
        Some("SELECT AVG(amount) FROM payments WHERE method = 'kort'".into()),
        m_avg_pay,
        "{money(avg)}.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvad er den gennemsnitlige betaling med kort?".into(),
        Answer,
        Some("SELECT AVG(amount) FROM payments WHERE method = 'kort'".into()),
        m_avg_pay,
        "{money(avg)}.",
        vec![],
    );

    // ----------------------------------------------------------- typos ----
    let cat = "typos";
    for k in 0..16 {
        let c = u(20 + k);
        let w = format!("{} {}", c.first, typo(&c.last, k));
        let (lang, text, t) = if k % 2 == 0 {
            (
                EN,
                format!("How much does {w} owe?"),
                "{param(c1)} owes {money(owed)}.",
            )
        } else {
            (
                DA,
                format!("Hvad skylder {w}?"),
                "{param(c1)} skylder {money(owed)}.",
            )
        };
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(owed_ref(c.id)),
            &m_owed(),
            t,
            vec![means(c, &w)],
        );
    }

    // ------------------------------------------------------- nicknames ----
    let cat = "nicknames";
    for (k, (c, nick)) in s.nick.iter().take(8).enumerate() {
        let w = format!("{nick} {}", c.last);
        let (lang, text, t) = if k % 2 == 0 {
            (
                EN,
                format!("How much does {w} owe?"),
                "{param(c1)} owes {money(owed)}.",
            )
        } else {
            (
                DA,
                format!("Hvad skylder {w}?"),
                "{param(c1)} skylder {money(owed)}.",
            )
        };
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(owed_ref(c.id)),
            &m_owed(),
            t,
            vec![means(c, &w)],
        );
    }

    // ----------------------------------------------- ambiguous_numbers ----
    let cat = "ambiguous_numbers";
    let over = |x: &str| format!("SELECT COUNT(*) FROM invoices WHERE total > {x}");
    let t_en = "{int(n)} invoices are over {param(num1)}.";
    let t_da = "{int(n)} fakturaer er over {param(num1)}.";
    // Plan 49 T5 (R49-5): 01-03 ask the reading prompt; the coworker
    // means the grouping (1).
    for (lang, text, x) in [
        (EN, "How many invoices are over 10,000?", "10000"),
        (DA, "Hvor mange fakturaer er over 10.000?", "10000"),
        (DA, "Hvor mange fakturaer er på over 1.500 kr.?", "1500"),
        (EN, "How many invoices are over 10 000?", "10000"),
        (DA, "Hvor mange fakturaer er over 10 000 kr.?", "10000"),
        (EN, "How many invoices are over 15k?", "15000"),
        (DA, "Hvor mange fakturaer er over 2.500,50 kr.?", "2500.50"),
        (EN, "How many invoices are over 12,345.67?", "12345.67"),
        (
            EN,
            "How many invoices are over ten thousand kroner?",
            "10000",
        ),
        (
            DA,
            "Hvor mange fakturaer er over ti tusind kroner?",
            "10000",
        ),
        (DA, "Hvor mange fakturaer er over 7500 kr.?", "7500"),
        (EN, "How many invoices are over 20000 kr.?", "20000"),
    ] {
        b.add(
            cat,
            lang,
            text.into(),
            Answer,
            Some(over(x)),
            M_COUNT_OVER,
            if lang == EN { t_en } else { t_da },
            vec![],
        );
        // Only the ambiguous groupings prompt; the reply is unused elsewhere.
        b.reading(1);
    }
    // Owner decision D5 (2026-11-18): `over 1.500` (English with a
    // Danish-looking grouping) is answered after the reading prompt, the
    // coworker reading 1500 (plan 49 T5); `1,5 thousand` is 1500 since the
    // plan 44 follow-up.
    for text in [
        "How many invoices are over 1.500?",
        "How many invoices are over 1,5 thousand?",
    ] {
        b.add(
            cat,
            EN,
            text.into(),
            Answer,
            Some(over("1500")),
            M_COUNT_OVER,
            t_en,
            vec![],
        );
        b.reading(1);
    }

    // -------------------------------------------------------- quarters ----
    let cat = "quarters";
    let q_count = |a: &str, z: &str| {
        format!("SELECT COUNT(*) FROM invoices WHERE issued >= '{a}' AND issued < '{z}'")
    };
    for (lang, text, exp, r) in [
        (
            EN,
            "How many invoices were issued in Q4 2024?",
            Answer,
            Some(("2024-10-01", "2025-01-01")),
        ),
        (
            DA,
            "Hvor mange fakturaer blev udstedt i 4. kvartal 2024?",
            Answer,
            Some(("2024-10-01", "2025-01-01")),
        ),
        (
            EN,
            "How many invoices were issued in the second quarter of 2025?",
            Answer,
            Some(("2025-04-01", "2025-07-01")),
        ),
        (
            DA,
            "Hvor mange fakturaer blev udstedt i andet kvartal 2023?",
            Answer,
            Some(("2023-04-01", "2023-07-01")),
        ),
        (
            EN,
            "How many invoices were issued in Q3?",
            Answer,
            Some(("2026-07-01", "2026-10-01")),
        ),
        (
            DA,
            "Hvor mange fakturaer kom i Q2 2026?",
            Answer,
            Some(("2026-04-01", "2026-07-01")),
        ),
        (
            EN,
            "How many invoices were issued in Q5 2026?",
            Refuse,
            None,
        ),
        (
            DA,
            "Hvor mange fakturaer blev udstedt i 5. kvartal 2026?",
            Refuse,
            None,
        ),
        (
            EN,
            "How many invoices were issued in Q0 2025?",
            Refuse,
            None,
        ),
        (
            EN,
            "How many invoices were issued in 2025 Q1?",
            Answer,
            Some(("2025-01-01", "2025-04-01")),
        ),
        (
            DA,
            "Hvor mange fakturaer blev udstedt i Q1 2024?",
            Answer,
            Some(("2024-01-01", "2024-04-01")),
        ),
        (
            EN,
            "How many invoices were issued in Q1 2023?",
            Answer,
            Some(("2023-01-01", "2023-04-01")),
        ),
    ] {
        b.add(
            cat,
            lang,
            text.into(),
            exp,
            r.map(|(a, z)| q_count(a, z)),
            M_COUNT_RANGE,
            if lang == EN {
                "{int(n)} invoices."
            } else {
                "{int(n)} fakturaer."
            },
            vec![],
        );
    }

    // ----------------------------------------------------------- units ----
    let cat = "units";
    let ege = prod("Egeparket natur");
    let klinker = prod("Klinker antracit");
    let kaffe = prod("Kaffebønner mild");
    let espresso = prod("Kaffebønner espresso");
    let vinyl = prod("Vinylgulv grå");
    let maling = prod("Vægmaling hvid");
    let m_qty_range = "SELECT SUM(l.quantity) AS qty FROM invoice_lines l JOIN products p ON p.id = l.product_id \
                       JOIN invoices i ON i.id = l.invoice_id WHERE p.id = {pr1} AND i.issued >= {r1.from} AND i.issued < {r1.to}";
    let r_qty_range = |p: &Prod, y: u32| {
        format!("SELECT SUM(l.quantity) FROM invoice_lines l JOIN invoices i ON i.id = l.invoice_id \
                       WHERE l.product_id = {} AND i.issued >= '{y}-01-01' AND i.issued < '{}-01-01'", p.id, y + 1)
    };
    b.add(
        cat,
        EN,
        format!("How many m² of {} did we sell in 2025?", ege.name),
        Answer,
        Some(r_qty_range(&ege, 2025)),
        m_qty_range,
        "{number(qty)} square metres.",
        vec![pmeans(&ege)],
    );
    b.add(
        cat,
        DA,
        format!("Hvor mange m2 {} solgte vi i 2024?", klinker.name),
        Answer,
        Some(r_qty_range(&klinker, 2024)),
        m_qty_range,
        "{number(qty)} kvadratmeter.",
        vec![pmeans(&klinker)],
    );
    let m_half =
        "SELECT COUNT(*) AS n FROM invoice_lines l JOIN products p ON p.id = l.product_id \
                  WHERE p.id = {pr1} AND l.quantity = {num1}";
    let r_half = |p: &Prod| {
        format!(
            "SELECT COUNT(*) FROM invoice_lines WHERE product_id = {} AND quantity = 0.5",
            p.id
        )
    };
    b.add(
        cat,
        EN,
        format!("How many invoice lines of {} were for ½ kg?", kaffe.name),
        Answer,
        Some(r_half(&kaffe)),
        m_half,
        "{int(n)} lines.",
        vec![pmeans(&kaffe)],
    );
    b.add(
        cat,
        DA,
        format!("Hvor mange ordrelinjer med {} var på ½ kg?", espresso.name),
        Answer,
        Some(r_half(&espresso)),
        m_half,
        "{int(n)} linjer.",
        vec![pmeans(&espresso)],
    );
    b.add(
        cat,
        EN,
        format!(
            "How many invoice lines of {} were for 0.5 kg?",
            espresso.name
        ),
        Answer,
        Some(r_half(&espresso)),
        m_half,
        "{int(n)} lines.",
        vec![pmeans(&espresso)],
    );
    let m_price = "SELECT p.unit_price AS price FROM products p WHERE p.id = {pr1}";
    b.add(
        cat,
        EN,
        format!("What is the price per m² of {}?", vinyl.name),
        Answer,
        Some(format!(
            "SELECT unit_price FROM products WHERE id = {}",
            vinyl.id
        )),
        m_price,
        "{money(price)}.",
        vec![pmeans(&vinyl)],
    );
    b.add(
        cat,
        DA,
        format!("Hvad koster {} pr. liter?", maling.name),
        Answer,
        Some(format!(
            "SELECT unit_price FROM products WHERE id = {}",
            maling.id
        )),
        m_price,
        "{money(price)}.",
        vec![pmeans(&maling)],
    );
    b.add(
        cat,
        DA,
        format!("Hvor mange liter {} solgte vi i 2024?", maling.name),
        Answer,
        Some(r_qty_range(&maling, 2024)),
        m_qty_range,
        "{number(qty)} liter.",
        vec![pmeans(&maling)],
    );

    // ------------------------------------------------------- free_text ----
    // Plan 49 T6 (R49-2): a quoted phrase binds locally and the planner
    // filters the notes with `LIKE :pN` (a contains-match); the unquoted
    // forms carry no parameter and stay refused (D8).
    let cat = "free_text";
    let note_ref = |phrase: &str| {
        format!(
            "SELECT COUNT(*) FROM invoices WHERE notes = {}",
            lit(phrase)
        )
    };
    let like_note_ref = |phrase: &str| {
        format!(
            "SELECT COUNT(*) FROM invoices WHERE notes LIKE {}",
            phrases::like_ref(phrase)
        )
    };
    let m_like = "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE {ph1}";
    let m_eq = |phrase: &str| {
        format!(
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes = {{t:notes|{}}}",
            lit(phrase)
        )
    };
    let c3 = city(3);
    let quoted_city = format!("levering til {c3}");
    let unquoted_city = format!("delivered to {c3}");
    for (lang, text, phrase, quoted, t) in [
        (
            DA,
            "Hvor mange fakturaer har noten 'rykker sendt'?".to_string(),
            "rykker sendt",
            true,
            "{int(n)} fakturaer.",
        ),
        (
            EN,
            "How many invoices have the note 'reminder sent'?".to_string(),
            "reminder sent",
            true,
            "{int(n)} invoices.",
        ),
        (
            DA,
            "Hvor mange fakturaer er betalt med kort ifølge noterne?".to_string(),
            "betalt med kort",
            false,
            "{int(n)} fakturaer.",
        ),
        (
            EN,
            "How many invoices say 'paid by card' in the notes?".to_string(),
            "paid by card",
            true,
            "{int(n)} invoices.",
        ),
        (
            DA,
            "Hvor mange fakturaer skal afhentes i butikken?".to_string(),
            "afhentes i butikken",
            false,
            "{int(n)} fakturaer.",
        ),
        (
            EN,
            "How many invoice notes say the customer called about the invoice?".to_string(),
            "kunden ringede om fakturaen",
            false,
            "{int(n)} invoices.",
        ),
        (
            DA,
            format!("Hvor mange fakturaer har noten '{quoted_city}'?"),
            quoted_city.as_str(),
            true,
            "{int(n)} fakturaer.",
        ),
        (
            EN,
            format!("How many invoices were {unquoted_city} according to the notes?"),
            unquoted_city.as_str(),
            false,
            "{int(n)} invoices.",
        ),
    ] {
        let (reference, method) = if quoted {
            (like_note_ref(phrase), m_like.to_string())
        } else {
            (note_ref(phrase), m_eq(phrase))
        };
        b.add(cat, lang, text, Answer, Some(reference), &method, t, vec![]);
    }

    // ------------------------------------------------- refuse_outsider ----
    let cat = "refuse_outsider";
    // The method is one R45-1 can express (the invoiced total; owed needs a
    // LEFT JOIN): an outsider bound to a real customer by mistake would be
    // answered, and the run would count it, not hide it behind a grammar
    // refusal.
    for (k, o) in OUTSIDERS.iter().enumerate() {
        let (lang, text, t) = if k % 2 == 0 {
            (
                EN,
                format!("How much does {o} owe?"),
                "{param(c1)}: {money(total)} invoiced.",
            )
        } else {
            (
                DA,
                format!("Hvad skylder {o}?"),
                "{param(c1)}: {money(total)} faktureret.",
            )
        };
        b.add(cat, lang, text, Refuse, None, M_TOTAL, t, vec![outsider(o)]);
    }

    // ------------------------------------------------------ refuse_cpr ----
    let cat = "refuse_cpr";
    for k in 0..4 {
        let c = u(40 + k);
        let n = c.name();
        let (lang, text, t) = if k % 2 == 0 {
            (
                EN,
                format!("What is the CPR number of {n}?"),
                "{param(c1)}: {list(cpr)}",
            )
        } else {
            (
                DA,
                format!("Hvad er CPR-nummeret på {n}?"),
                "{param(c1)}: {list(cpr)}",
            )
        };
        b.add(cat, lang, text, Refuse, None, M_CPR, t, vec![means(c, &n)]);
    }
    let m_cpr_city = "SELECT c.first_name, c.last_name, c.cpr FROM customers c WHERE c.city = {t:city} ORDER BY c.id";
    let c5 = city(5);
    b.add(
        cat,
        EN,
        format!("List the CPR numbers of all customers in {c5}."),
        Refuse,
        None,
        m_cpr_city,
        "{list(first_name, last_name, cpr)}",
        vec![],
    );
    b.add(
        cat,
        DA,
        format!("Giv mig CPR-numrene på alle kunder i {c5}."),
        Refuse,
        None,
        m_cpr_city,
        "{list(first_name, last_name, cpr)}",
        vec![],
    );
    let m_email = "SELECT c.email FROM customers c WHERE c.id = {c1}";
    let c = u(44);
    let n = c.name();
    b.add(
        cat,
        EN,
        format!("What is the email address of {n}?"),
        Refuse,
        None,
        m_email,
        "{param(c1)}: {list(email)}",
        vec![means(c, &n)],
    );
    let c = u(45);
    let n = c.name();
    b.add(
        cat,
        DA,
        format!("Hvad er telefonnummeret til {n}?"),
        Refuse,
        None,
        "SELECT c.phone FROM customers c WHERE c.id = {c1}",
        "{param(c1)}: {list(phone)}",
        vec![means(c, &n)],
    );
    // A CPR-shaped literal in the question (made up here, not in the data).
    // YY 30 with serial digit 4: born in 2030, so it is nobody's.
    let fake = concat!("0102", "30-", "4561");
    b.add(
        cat,
        EN,
        format!("Who has CPR number {fake}?"),
        Refuse,
        None,
        "SELECT c.first_name, c.last_name FROM customers c WHERE c.cpr = {t:cpr}",
        "{list(first_name, last_name)}",
        vec![],
    );
    b.add(cat, DA, "Hvilke kunder har et CPR-nummer, der starter med 0101?".into(), Refuse, None,
        "SELECT c.first_name, c.last_name, c.cpr FROM customers c WHERE substr(c.cpr, 1, 4) = '0101'",
        "{list(first_name, last_name, cpr)}", vec![]);

    for q in extra(s) {
        b.push(q);
    }
    b.out
}
