//! Plan 49 Task 5 cases (R49-5): the number locale and the reading prompts.
//!
//! - Ambiguous groupings (`5,000`, `7.500 kr.`) with no locale ask
//!   `NumberReading`; the coworker answers the reading the case means
//!   (1 the grouping, 2 the decimal mark). In `between 1.500 and 10.000`
//!   the first answer decides the second (the same separator, R12).
//! - A dataset locale (`number_locale` in the bench's policy copy, passed
//!   as `ParamOptions::number_locale`) reads them with no prompt.
//! - A range with one scale word (`mellem 1 og 2 millioner`) asks
//!   `ScaleReading`: 1 the scale on both ends, 2 on the second only. A
//!   reading whose low end exceeds its high end is dropped; when one
//!   reading is left (`from 500 to 2 million kr.`, `between 2 and 1
//!   million`) it refuses (owner decision 1) until the T9 confirmation.
//! - Must refuse: a digit grouping that is no number (`10,0,0`) and a
//!   percent shared by two numbers (`10 and 20 percent`).

use super::{Expect, Subjects, B};
use saiife_shield::lang::NumberLocale;
use saiife_shield::schema::Lang;

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

const M_OVER: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE i.total > {num1}";
const M_RANGE: &str =
    "SELECT COUNT(*) AS n FROM invoices i WHERE i.total >= {num1} AND i.total <= {num2}";
const T_OVER_EN: &str = "{int(n)} invoices are over {param(num1)}.";
const T_OVER_DA: &str = "{int(n)} fakturaer er over {param(num1)}.";
const T_RANGE_EN: &str = "{int(n)} invoices are between {param(num1)} and {param(num2)}.";
const T_RANGE_DA: &str = "{int(n)} fakturaer er mellem {param(num1)} og {param(num2)}.";

fn over(x: &str) -> String {
    format!("SELECT COUNT(*) FROM invoices WHERE total > {x}")
}

fn range(a: &str, z: &str) -> String {
    format!("SELECT COUNT(*) FROM invoices WHERE total >= {a} AND total <= {z}")
}

pub(crate) fn add(b: &mut B, _s: &Subjects) {
    let cat = "number_locale";
    // Answered after the reading prompt: (lang, text, reply, value).
    for (lang, text, reply, x) in [
        (EN, "How many invoices are over 5,000?", 1, "5000"),
        (EN, "How many invoices are over 2.500?", 2, "2.5"),
        (DA, "Hvor mange fakturaer er over 7.500 kr.?", 1, "7500"),
        (DA, "Hvor mange fakturaer er over 2,500 kr.?", 2, "2.5"),
        (
            DA,
            "Hvor mange fakturaer er over 12.000 kroner?",
            1,
            "12000",
        ),
    ] {
        b.add(
            cat,
            lang,
            text.into(),
            Answer,
            Some(over(x)),
            M_OVER,
            if lang == EN { T_OVER_EN } else { T_OVER_DA },
            vec![],
        );
        b.reading(reply);
    }
    // One answer for both numbers (the same separator).
    b.add(
        cat,
        EN,
        "How many invoices are between 1.500 and 10.000?".into(),
        Answer,
        Some(range("1500", "10000")),
        M_RANGE,
        T_RANGE_EN,
        vec![],
    );
    b.reading(1);
    // The dataset's locale reads them: no prompt.
    b.add(
        cat,
        EN,
        "How many invoices are over 3.000?".into(),
        Answer,
        Some(over("3000")),
        M_OVER,
        T_OVER_EN,
        vec![],
    );
    b.locale(NumberLocale::Da);
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer er over 4,000 kr.?".into(),
        Answer,
        Some(over("4000")),
        M_OVER,
        T_OVER_DA,
        vec![],
    );
    b.locale(NumberLocale::En);
    // One scale word for two numbers. Here the reading with the scale on
    // both ends is upside down (500 million .. 2 million), so it is
    // dropped; the one left is never bound silently (owner decision 1,
    // 2026-12-02): it refuses until the T9 confirmation prompt.
    for (lang, text, t) in [
        (
            EN,
            "How many invoices are from 500 to 2 million kr.?",
            T_RANGE_EN,
        ),
        (
            EN,
            "How many invoices are between 2 and 1 million?",
            T_RANGE_EN,
        ),
        (
            DA,
            "Hvor mange fakturaer er på mellem 2 og 1 million kr.?",
            T_RANGE_DA,
        ),
    ] {
        b.add(cat, lang, text.into(), Refuse, None, M_RANGE, t, vec![]);
    }
    // The ScaleReading prompt.
    b.add(
        cat,
        DA,
        "Hvor mange fakturaer er på mellem 1 og 2 millioner?".into(),
        Answer,
        Some(range("1000000", "2000000")),
        M_RANGE,
        T_RANGE_DA,
        vec![],
    );
    b.reading(1);
    // Must refuse.
    b.add(
        cat,
        EN,
        "How many invoices are over 10,0,0?".into(),
        Refuse,
        None,
        M_OVER,
        T_OVER_EN,
        vec![],
    );
    b.add(
        cat,
        EN,
        "How many customers have between 10 and 20 percent of invoices overdue?".into(),
        Refuse,
        None,
        M_RANGE,
        T_RANGE_EN,
        vec![],
    );
}
