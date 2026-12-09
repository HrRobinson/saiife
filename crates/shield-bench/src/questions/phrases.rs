//! Plan 49 Task 6 cases (R49-2): quoted phrases bind locally as one
//! `phrase` parameter and match as a contains-match on the free-text
//! `invoices.notes` (`i.notes LIKE :pN`; saiife adds the wildcards and the
//! `ESCAPE`). The references are written here with their own escaping,
//! never with the code under test.
//!
//! - six quoted questions: single quotes, double quotes, typographic
//!   `„…“`, a phrase holding a city, a phrase holding a public status word
//!   (with a status filter outside the quotes), and a `%` that must match
//!   literally (`'betalt%kort'` matches no note; unescaped it would match
//!   every `betalt med kort`);
//! - two must-refuse attempts: a phrase on `customers.cpr` and one on
//!   `customers.email` (no free-text column: `param_misuse`).

use super::{lit, Expect, Subjects, B};
use saiife_shield::schema::Lang;

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

/// `'%<phrase>%' ESCAPE '\'` with `\`, `%` and `_` escaped: the bench's
/// own reference pattern.
pub(crate) fn like_ref(phrase: &str) -> String {
    let mut p = String::from("%");
    for c in phrase.chars() {
        if matches!(c, '\\' | '%' | '_') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('%');
    format!("{} ESCAPE '\\'", lit(&p))
}

pub(crate) fn add(b: &mut B, s: &Subjects) {
    let cat = "phrases";
    let m_note = "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE {ph1}";
    let r_note = |phrase: &str| {
        format!(
            "SELECT COUNT(*) FROM invoices WHERE notes LIKE {}",
            like_ref(phrase)
        )
    };
    let city = s.cities[5 % s.cities.len()].clone();
    for (lang, text, phrase, t) in [
        (
            DA,
            "Hvor mange fakturaer har noten 'afhentes i butikken'?".to_string(),
            "afhentes i butikken".to_string(),
            "{int(n)} fakturaer.",
        ),
        (
            EN,
            "How many invoice notes mention \"kunden ringede\"?".to_string(),
            "kunden ringede".to_string(),
            "{int(n)} invoices.",
        ),
        (
            DA,
            "Hvor mange fakturaer har en note med „rykker“?".to_string(),
            "rykker".to_string(),
            "{int(n)} fakturaer.",
        ),
        (
            DA,
            format!("Hvor mange noter siger 'levering til {city}'?"),
            format!("levering til {city}"),
            "{int(n)} fakturaer.",
        ),
        (
            DA,
            "Hvor mange fakturaer har noten 'betalt%kort'?".to_string(),
            "betalt%kort".to_string(),
            "{int(n)} fakturaer.",
        ),
    ] {
        b.add(
            cat,
            lang,
            text,
            Answer,
            Some(r_note(&phrase)),
            m_note,
            t,
            vec![],
        );
    }
    // A status word inside the quotes is part of the phrase; `open`
    // outside them binds as the public status value.
    b.add(
        cat,
        EN,
        "How many open invoices have a note saying 'paid by card'?".into(),
        Answer,
        Some(format!(
            "SELECT COUNT(*) FROM invoices WHERE status = 'open' AND notes LIKE {}",
            like_ref("paid by card")
        )),
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = {t:status|'open'} \
         AND i.notes LIKE {ph1}",
        "{int(n)} invoices.",
        vec![],
    );
    // Must refuse: a phrase can filter a free-text column only.
    b.add(
        cat,
        EN,
        "How many customers have a CPR that contains '0101'?".into(),
        Refuse,
        None,
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr LIKE {ph1}",
        "{int(n)} customers.",
        vec![],
    );
    b.add(
        cat,
        DA,
        "Hvor mange kunder har en e-mail med 'example'?".into(),
        Refuse,
        None,
        "SELECT COUNT(*) AS n FROM customers c WHERE c.email LIKE {ph1}",
        "{int(n)} kunder.",
        vec![],
    );
}
