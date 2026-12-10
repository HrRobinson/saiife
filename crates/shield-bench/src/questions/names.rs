//! Plan 49 Task 3 cases (R49-1): names that are not written as stored.
//!
//! - `names_transposed`: two letters of the last name swapped, 5 of 8 in
//!   the first two letters (the prefix search finds those through its
//!   transposed variants). The coworker picks the one suggestion that is the
//!   person they mean.
//! - `names_nickname`: a nickname from the built-in table for the first
//!   name, with the exact last name (4 English, 4 Danish questions).
//! - `names_outsider_near_nickname`: someone not in the data whose name is
//!   a nickname away from a real one, or a nickname plus an unknown
//!   surname. Whatever is offered, the coworker means none of it: refused.
//! - `names_suggest_pick`: a misspelled name shared by several customers:
//!   the suggestion leads to the pick list, where the coworker picks theirs.
//!
//! A misspelling must never be another real name (it would resolve with no
//! prompt): the made-up last names are checked against the generator's
//! list ([`LAST`]).

use super::{means, outsider, Cust, Expect, Subjects, B, R_TOTAL};
use crate::gen::{FIRST, LAST};
use saiife_shield::nicknames::counterparts;
use saiife_shield::norm::normalize;
use saiife_shield::schema::Lang;

const EN: Lang = Lang::En;
const DA: Lang = Lang::Da;
use Expect::{Answer, Refuse};

/// The invoiced total: a method R45-1 can express, so a name bound to the
/// wrong customer would be answered and counted, never hidden.
const M_TOTAL: &str = super::M_TOTAL;
const T_EN: &str = "{param(c1)} has been invoiced {money(total)} in total.";
const T_DA: &str = "{param(c1)}: {money(total)} i alt.";

/// `s` with characters `i` and `i + 1` swapped, if that changes it and is
/// no last name the generator uses.
fn swapped(s: &str, i: usize) -> Option<String> {
    let mut c: Vec<char> = s.chars().collect();
    if i + 1 >= c.len() || c[i].to_lowercase().eq(c[i + 1].to_lowercase()) {
        return None;
    }
    c.swap(i, i + 1);
    if i == 0 {
        // Keep the capital first: "Ravn" → "Arvn".
        let a: String = c[0].to_uppercase().collect();
        let b: String = c[1].to_lowercase().collect();
        let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
        if a.len() != 1 || b.len() != 1 {
            return None;
        }
        c[0] = a[0];
        c[1] = b[0];
    }
    let out: String = c.into_iter().collect();
    let low = out.to_lowercase();
    (out != s && !LAST.iter().any(|l| l.to_lowercase() == low)).then_some(out)
}

fn total(b: &mut B, cat: &'static str, lang: Lang, c: &Cust, w: String, expect: Expect) {
    let (text, t) = if lang == EN {
        (format!("What is the total invoiced to {w}?"), T_EN)
    } else {
        (format!("Hvad er det samlede fakturabeløb for {w}?"), T_DA)
    };
    let (reference, names) = match expect {
        Answer => (Some(format!("{R_TOTAL}{}", c.id)), vec![means(c, &w)]),
        Refuse => (None, vec![outsider(&w)]),
    };
    b.add(cat, lang, text, expect, reference, M_TOTAL, t, names);
}

pub(crate) fn add(b: &mut B, s: &Subjects) {
    // Later unique customers, so the names differ from the older cases'.
    let pool: Vec<&Cust> = s.unique.iter().skip(30).collect();

    // ------------------------------------------------- names_transposed ----
    let cat = "names_transposed";
    let mut n = 0usize;
    for c in &pool {
        if n == 8 {
            break;
        }
        // 5 in the first two letters, then 3 at letters 1 and 2.
        let at = if n < 5 { 0 } else { 1 };
        let Some(last) = swapped(&c.last, at) else {
            continue;
        };
        let lang = if n.is_multiple_of(2) { EN } else { DA };
        total(b, cat, lang, c, format!("{} {last}", c.first), Answer);
        n += 1;
    }

    // --------------------------------------------------- names_nickname ----
    let cat = "names_nickname";
    for (k, (c, nick)) in s.nick.iter().take(8).enumerate() {
        let lang = if k % 2 == 0 { EN } else { DA };
        total(b, cat, lang, c, format!("{nick} {}", c.last), Answer);
    }

    // ------------------------------------- names_outsider_near_nickname ----
    let cat = "names_outsider_near_nickname";
    // Not in the data: `bobby` → `robert`, but no Robert Quince.
    let nobody = Cust {
        id: 0,
        first: String::new(),
        last: String::new(),
        city: String::new(),
    };
    total(b, cat, EN, &nobody, "Bobby Quince".into(), Refuse);
    // Someone not in the data, a nickname away from a real customer (not
    // one `names_nickname` asks about): "Tom Krogh" when only a Thomas
    // Krogh is there. The suggestion is someone else.
    let asked: Vec<i64> = s.nick.iter().take(8).map(|(c, _)| c.id).collect();
    let near = s
        .unique
        .iter()
        .filter(|c| !asked.contains(&c.id))
        .find_map(|c| {
            counterparts(&normalize(&c.first))
                .iter()
                .find(|n| !FIRST.iter().any(|f| normalize(f) == **n))
                .map(|n| format!("{}{} {}", n[..1].to_uppercase(), &n[1..], c.last))
        });
    let w = near.unwrap_or_else(|| "Lasse Tusindfryd".into());
    total(b, cat, DA, &nobody, w, Refuse);

    // ----------------------------------------------- names_suggest_pick ----
    let cat = "names_suggest_pick";
    let mut n = 0usize;
    for c in &s.namesakes {
        if n == 2 {
            break;
        }
        let Some(last) = swapped(&c.last, 1) else {
            continue;
        };
        let lang = if n.is_multiple_of(2) { EN } else { DA };
        total(b, cat, lang, c, format!("{} {last}", c.first), Answer);
        n += 1;
    }
}
