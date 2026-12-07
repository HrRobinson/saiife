//! Plan 44 Task 1: language, number words and literal parsing.

use saiife_shield::lang::*;
use saiife_shield::schema::{Decimal, Lang};

fn d(s: &str) -> Decimal {
    Decimal::parse_plain(s).unwrap()
}

fn one(text: &str, lang: Lang) -> Literal {
    let v = find_literals(text, lang).unwrap();
    assert_eq!(v.len(), 1, "{text}: {v:?}");
    assert_eq!((v[0].start, v[0].end), (0, text.len()), "{text}");
    v[0].lit.clone()
}

fn amount(v: &str, cur: Option<&str>) -> Literal {
    Literal::Amount {
        value: d(v),
        currency: cur.map(str::to_string),
    }
}

fn range(a: &str, b: &str) -> Literal {
    Literal::DateRange {
        from: a.into(),
        to_exclusive: b.into(),
    }
}

fn word(lang: Lang, t: &str) -> Option<Decimal> {
    number_words(lang)
        .parse_at(t, 0)
        .and_then(|(e, v)| (e == t.len()).then_some(v))
}

#[test]
fn detects_danish() {
    assert_eq!(detect_lang("Hvad skylder Anna Berg?"), Lang::Da);
    assert_eq!(detect_lang("What does Anna owe?"), Lang::En);
    assert_eq!(detect_lang("Søren"), Lang::Da);
}

#[test]
fn parses_amounts() {
    assert_eq!(one("10 000", Lang::En), amount("10000", None));
    assert_eq!(one("10.000,50", Lang::Da), amount("10000.50", None));
    assert_eq!(one("10.000,50", Lang::En), amount("10000.50", None));
    assert_eq!(one("10,000.50", Lang::En), amount("10000.50", None));
    assert_eq!(one("15k", Lang::En), amount("15000", None));
    assert_eq!(one("kr. 500", Lang::Da), amount("500", Some("kr")));
    assert_eq!(one("500 NOK", Lang::En), amount("500", Some("NOK")));
    assert_eq!(one("$1,500", Lang::En), amount("1500", Some("USD")));
    assert_eq!(one("500,-", Lang::Da), amount("500", Some("kr")));
    assert_eq!(one("3", Lang::En), Literal::Integer(3));
    assert_eq!(one("15%", Lang::En), Literal::Percent(d("15")));
    assert_eq!(one("12,5 procent", Lang::Da), Literal::Percent(d("12.5")));
}

#[test]
fn parses_dates() {
    assert_eq!(
        one("2026-07-01", Lang::En),
        Literal::Date("2026-07-01".into())
    );
    assert_eq!(
        one("1 July 2026", Lang::En),
        Literal::Date("2026-07-01".into())
    );
    assert_eq!(
        one("1. juli 2026", Lang::Da),
        Literal::Date("2026-07-01".into())
    );
    assert_eq!(
        one("1.7.2026", Lang::Da),
        Literal::Date("2026-07-01".into())
    );
    assert_eq!(
        one("July 1, 2026", Lang::En),
        Literal::Date("2026-07-01".into())
    );
    let q3 = range("2026-07-01", "2026-10-01");
    assert_eq!(one("Q3 2026", Lang::En), q3);
    assert_eq!(one("3. kvartal 2026", Lang::Da), q3);
    assert_eq!(one("third quarter 2026", Lang::En), q3);
    assert_eq!(
        one("juli 2026", Lang::Da),
        range("2026-07-01", "2026-08-01")
    );
    assert_eq!(
        one("December 2026", Lang::En),
        range("2026-12-01", "2027-01-01")
    );
    assert_eq!(one("Q4 2026", Lang::En), range("2026-10-01", "2027-01-01"));
    assert_eq!(one("2026", Lang::En), range("2026-01-01", "2027-01-01"));
    assert!(find_literals("2026-02-30", Lang::En).is_err());
    assert!(find_literals("5. kvartal 2026", Lang::Da).is_err());
    let ds = find_dates("fra 1. juli 2026 til 2026-08-01", Lang::Da);
    assert_eq!(ds.len(), 2);
    assert_eq!(ds[1].2, "2026-08-01");
}

#[test]
fn number_words_en() {
    assert_eq!(word(Lang::En, "twenty-one"), Some(d("21")));
    assert_eq!(word(Lang::En, "twenty one"), Some(d("21")));
    assert_eq!(word(Lang::En, "three hundred and five"), Some(d("305")));
    assert_eq!(word(Lang::En, "a dozen"), Some(d("12")));
    assert_eq!(word(Lang::En, "two dozen"), Some(d("24")));
    assert_eq!(word(Lang::En, "a thousand"), Some(d("1000")));
    assert_eq!(
        word(Lang::En, "one million two thousand five"),
        Some(d("1002005"))
    );
    assert_eq!(word(Lang::En, "first"), Some(d("1")));
    assert_eq!(word(Lang::En, "twelfth"), Some(d("12")));
    assert_eq!(word(Lang::En, "a"), None);
    assert_eq!(word(Lang::En, "an"), None);
    assert_eq!(word(Lang::En, "to"), None);
    let nw = number_words(Lang::En);
    assert!(nw.is_number_word("hundred") && !nw.is_number_word("a"));
}

#[test]
fn number_words_da() {
    assert_eq!(word(Lang::Da, "enogtyve"), Some(d("21")));
    assert_eq!(word(Lang::Da, "halvtreds"), Some(d("50")));
    assert_eq!(word(Lang::Da, "femoghalvtreds"), Some(d("55")));
    assert_eq!(word(Lang::Da, "to hundrede og fem"), Some(d("205")));
    assert_eq!(word(Lang::Da, "ti tusind"), Some(d("10000")));
    assert_eq!(word(Lang::Da, "første"), Some(d("1")));
    assert_eq!(word(Lang::Da, "én"), Some(d("1")));
    assert_eq!(word(Lang::Da, "ét"), Some(d("1")));
    assert_eq!(word(Lang::Da, "en"), None);
    assert_eq!(word(Lang::Da, "et"), None);
    assert_eq!(word(Lang::Da, "to"), Some(d("2")));
    assert_eq!(word(Lang::En, "to"), None);
    let v = find_literals("mere end ti tusind", Lang::Da).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].start, v[0].end), (9, 18));
    assert_eq!(v[0].lit, amount("10000", None));
}

#[test]
fn find_numbers_mixed() {
    let t = "18,420.00 NOK across 3 open invoices, 15% over";
    let v = find_numbers(t, Lang::En);
    assert_eq!(v.len(), 3);
    assert_eq!(v[0], (0, 9, d("18420.00")));
    assert_eq!(&t[v[1].0..v[1].1], "3");
    assert_eq!(v[1].2, d("3"));
    assert_eq!(&t[v[2].0..v[2].1], "15%");
    assert_eq!(v[2].2, d("15"));
    let w = find_numbers("send tre fakturaer og twenty-one more", Lang::Da);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].2, d("3"));
}

#[test]
fn danish_grouping() {
    let v = find_numbers("18.420,00 kr", Lang::Da);
    assert_eq!(v, vec![(0, 9, d("18420.00"))]);
    let v = find_numbers("18 420,00 kr", Lang::Da);
    assert_eq!(v[0].2, d("18420.00"));
}

#[test]
fn bad_literal_refuses() {
    let e = find_literals("over 10,0,0", Lang::En).unwrap_err();
    assert_eq!((e.start, e.end), (5, 11));
    assert!(!e.to_string().contains("10,0,0"));
}

#[test]
fn literals_in_a_question() {
    let t = "Hvilke kunder skylder mere end 10.000,50 kr. i 3. kvartal 2026?";
    let v = find_literals(t, Lang::Da).unwrap();
    assert_eq!(v.len(), 2, "{v:?}");
    assert_eq!(v[0].lit, amount("10000.50", Some("kr")));
    assert_eq!(v[1].lit, range("2026-07-01", "2026-10-01"));
    assert_eq!(&t[v[1].start..v[1].end], "3. kvartal 2026");
    let t = "over 10k from 1 July 2026 across a dozen customers";
    let v = find_literals(t, Lang::En).unwrap();
    assert_eq!(v.len(), 3);
    assert_eq!(v[2].lit, Literal::Integer(12));
}

#[test]
fn kelvin_and_dotted_i_never_panic() {
    for t in [
        "5\u{212A}",
        "5\u{212A}r",
        "500 \u{212A}r",
        "July 5\u{212A}",
        "5\u{130}",
        "5\u{df}",
        "5\u{17f}t",
        "5\u{130}nd",
        "1\u{212A}\u{212A}",
        "Q3\u{212A} 2026",
    ] {
        for l in [Lang::En, Lang::Da] {
            let _ = find_literals(t, l);
            let _ = find_numbers(t, l);
            let _ = find_dates(t, l);
            let _ = detect_lang(t);
        }
    }
    // the Kelvin sign is not the multiplier k
    assert_eq!(find_numbers("5\u{212A}", Lang::En)[0].2, d("5"));
}

#[test]
fn non_ascii_numerics_are_seen() {
    let n = |t: &str| find_numbers(t, Lang::En);
    assert_eq!(n("x\u{b2}")[0].2, d("2"));
    assert_eq!(n("\u{ff15}")[0].2, d("5"));
    assert_eq!(n("\u{ff15}\u{ff15}")[0], (0, 6, d("55")));
    // Plan 49 R49-3: `½` is a number now (it stays unreadable for the
    // firewall's own scan).
    assert_eq!(n("\u{bd}")[0].2, d("0.5"));
    assert_eq!(find_unreadable_numerics("\u{bd}"), vec![(0, 2)]);
    for t in ["\u{661}\u{662}\u{663}", "\u{2153}"] {
        assert!(n(t).is_empty(), "{t}");
        assert_eq!(find_unreadable_numerics(t), vec![(0, t.len())], "{t}");
    }
    assert!(find_unreadable_numerics("\u{b2} \u{ff15} 12").is_empty());
    for t in ["x\u{b2}", "\u{ff15}", "\u{661}\u{662}\u{663}", "\u{2153}"] {
        let e = find_literals(t, Lang::En).unwrap_err();
        assert!(e.end > e.start);
    }
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

#[test]
fn never_panics_on_any_utf8() {
    let frags = [
        "5",
        "10",
        "2026",
        "1",
        ",",
        ".",
        " ",
        "-",
        "%",
        "k",
        "K",
        "m",
        "st",
        "nd",
        "rd",
        "th",
        "\u{212A}",
        "\u{130}",
        "\u{df}",
        "\u{17f}",
        "æ",
        "ø",
        "å",
        "\u{1f600}",
        "e\u{301}",
        "\u{5d0}\u{5d1}",
        "\u{627}\u{644}",
        "\u{661}",
        "\u{ff15}",
        "\u{b2}",
        "\u{bd}",
        "July",
        "juli",
        "Q3",
        "kr.",
        "$",
        "€",
        "twenty",
        "one",
        "a",
        "en",
        "og",
        "and",
        "hundred",
        "tusind",
        "kvartal",
        "quarter",
        "\u{a0}",
        "\u{202f}",
        "of",
        "2026-07-01",
        "1.7.2026",
        "B2B",
        "address2",
        "abc",
        "10,000",
        "1.500",
        "kg",
        "£",
        "pct",
    ];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..4000 {
        let n = 1 + xorshift(&mut seed) % 8;
        let mut t = String::new();
        for _ in 0..n {
            t.push_str(frags[(xorshift(&mut seed) % frags.len() as u64) as usize]);
        }
        let _ = detect_lang(&t);
        let _ = find_unreadable_numerics(&t);
        for l in [Lang::En, Lang::Da] {
            let _ = find_literals(&t, l);
            let _ = find_literals_detected(&t, l);
            let _ = find_numbers(&t, l);
            let _ = find_dates(&t, l);
            let nw = number_words(l);
            for (i, _) in t.char_indices() {
                let _ = nw.parse_at(&t, i);
            }
            let _ = nw.parse_at(&t, t.len());
            let _ = nw.is_number_word(&t);
        }
    }
}

// ---------------------------------------- final review fix wave (I1, I3) ----

#[test]
fn function_words_decide_the_language() {
    // Ruling P-27.
    assert_eq!(
        detect_lang("What does Søren Ærø owe, and is it over 10,000?"),
        Lang::En
    );
    assert_eq!(detect_lang("hvad skylder søren ærø"), Lang::Da);
    assert_eq!(detect_lang("Søren Ærø"), Lang::Da);
    // A tie: the letter decides.
    assert_eq!(detect_lang("Søren har what"), Lang::Da);
    assert_eq!(detect_lang("Anna har what"), Lang::En);
    // One Danish word is not enough without a letter.
    assert_eq!(detect_lang("Anna har"), Lang::En);
    assert_eq!(detect_lang("Søren har"), Lang::Da);
}

#[test]
fn single_three_digit_group_is_ambiguous_when_detected() {
    for (t, lang) in [
        ("over 10,000", Lang::En),
        ("over 10.000", Lang::En),
        ("over 1,500", Lang::Da),
        ("over 999.999 kr", Lang::Da),
        ("$1,500", Lang::En),
        ("10,000k", Lang::En),
    ] {
        let e = find_literals_detected(t, lang).unwrap_err();
        assert_eq!(e.why, AMBIGUOUS_NUMBER, "{t}");
        assert!(!e.to_string().contains(&t[e.start..e.end]), "{t}");
    }
    // Not ambiguous: two separators, a space group, other group sizes.
    let ok = |t: &str, l| {
        let v = find_literals_detected(t, l).unwrap();
        assert_eq!(v.len(), 1, "{t}");
        v[0].lit.clone()
    };
    assert_eq!(ok("10.000,50", Lang::En), amount("10000.50", None));
    assert_eq!(ok("10,000.50", Lang::Da), amount("10000.50", None));
    assert_eq!(ok("1.234.567", Lang::En), amount("1234567", None));
    assert_eq!(ok("10 000", Lang::En), amount("10000", None));
    assert_eq!(ok("3.14", Lang::En), amount("3.14", None));
    assert_eq!(ok("12,5", Lang::Da), amount("12.5", None));
    assert_eq!(ok("1234,567", Lang::Da), amount("1234.567", None));
    assert_eq!(ok("1.7.2026", Lang::Da), Literal::Date("2026-07-01".into()));
    // An explicit language keeps reading by its decimal mark.
    assert_eq!(one("10,000", Lang::Da), amount("10.000", None));
    assert_eq!(one("10,000", Lang::En), amount("10000", None));
    assert_eq!(one("10.000", Lang::Da), amount("10000", None));
}

#[test]
fn glued_digits_stay_text() {
    // Ruling P-29: a letter right before, or a letter right after that is
    // not k/m, st/nd/rd/th or a currency word.
    for t in [
        "address2",
        "an empty address2 here",
        "segment B2B",
        "abc12",
        "12abc",
        "15kg",
        "covid19",
        "x1,000",
        "$5abc",
        "v1.2.3",
    ] {
        for l in [Lang::En, Lang::Da] {
            assert!(find_literals(t, l).unwrap().is_empty(), "{t}");
            assert!(find_literals_detected(t, l).unwrap().is_empty(), "{t}");
        }
    }
    assert_eq!(one("15k", Lang::En), amount("15000", None));
    assert_eq!(one("2m", Lang::En), amount("2000000", None));
    assert_eq!(one("3rd", Lang::En), Literal::Integer(3));
    assert_eq!(one("21st", Lang::En), Literal::Integer(21));
    assert_eq!(one("500kr", Lang::Da), amount("500", Some("kr")));
    // Next to a glued run, a real literal is still found.
    let t = "address2 over 500";
    let v = find_literals(t, Lang::En).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(&t[v[0].start..v[0].end], "500");
}

#[test]
fn minus_sign_is_not_in_the_span() {
    let t = "balance under -500";
    let v = find_literals(t, Lang::En).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(&t[v[0].start..v[0].end], "500");
    assert_eq!(v[0].lit, Literal::Integer(500));
    assert_eq!(&t[..v[0].start], "balance under -");
}

#[test]
fn euro_pound_and_pct() {
    assert_eq!(one("€500", Lang::En), amount("500", Some("EUR")));
    assert_eq!(one("€ 1.500,50", Lang::Da), amount("1500.50", Some("EUR")));
    assert_eq!(one("£20", Lang::En), amount("20", Some("GBP")));
    assert_eq!(one("£1,500", Lang::En), amount("1500", Some("GBP")));
    assert_eq!(one("500 EUR", Lang::En), amount("500", Some("EUR")));
    assert_eq!(one("12 pct", Lang::Da), Literal::Percent(d("12")));
    assert_eq!(one("5,5 pct", Lang::Da), Literal::Percent(d("5.5")));
    assert_eq!(one("7 percent", Lang::En), Literal::Percent(d("7")));
}

// ------------------------------- plan 44 follow-up: bench item 1 (meaning) ----

#[test]
fn half_years_are_one_date_range() {
    let h1 = range("2024-01-01", "2024-07-01");
    let h2 = range("2024-07-01", "2025-01-01");
    for (t, l, want) in [
        ("første halvår 2024", Lang::Da, &h1),
        ("andet halvår 2024", Lang::Da, &h2),
        ("1. halvår 2024", Lang::Da, &h1),
        ("2. halvår 2024", Lang::Da, &h2),
        ("første halvår af 2024", Lang::Da, &h1),
        ("første halvdel af 2024", Lang::Da, &h1),
        ("first half of 2024", Lang::En, &h1),
        ("second half of 2024", Lang::En, &h2),
        ("first half 2024", Lang::En, &h1),
        ("1st half of 2024", Lang::En, &h1),
        ("H1 2024", Lang::En, &h1),
        ("h2 2024", Lang::En, &h2),
        ("H1/2024", Lang::En, &h1),
        ("H2-2024", Lang::Da, &h2),
        ("2024 H1", Lang::En, &h1),
        ("2024-H2", Lang::Da, &h2),
    ] {
        assert_eq!(&one(t, l), want, "{t}");
    }
    assert!(find_literals("tredje halvår 2024", Lang::Da).is_err());
    assert!(find_literals("third half of 2024", Lang::En).is_err());
}

#[test]
fn ordinal_quarters_take_of_and_year_first() {
    let q2 = range("2025-04-01", "2025-07-01");
    for (t, l) in [
        ("second quarter of 2025", Lang::En),
        ("second quarter 2025", Lang::En),
        ("2nd quarter of 2025", Lang::En),
        ("andet kvartal 2025", Lang::Da),
        ("andet kvartal af 2025", Lang::Da),
        ("2. kvartal 2025", Lang::Da),
        ("Q2 of 2025", Lang::En),
        ("Q2 af 2025", Lang::Da),
        ("2025 Q2", Lang::En),
        ("2025-Q2", Lang::En),
        ("2025/q2", Lang::Da),
    ] {
        assert_eq!(one(t, l), q2, "{t}");
    }
    let t = "What was the revenue in the second quarter of 2025?";
    let v = find_literals(t, Lang::En).unwrap();
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(&t[v[0].start..v[0].end], "second quarter of 2025");
    assert_eq!(v[0].lit, q2);
}

#[test]
fn a_scale_word_after_digits_is_one_amount() {
    for (t, l, v, cur) in [
        ("1,5 thousand", Lang::En, "1500", None),
        ("1.5 thousand", Lang::En, "1500", None),
        ("1,5 tusind", Lang::Da, "1500", None),
        ("1,5 tusinde kr.", Lang::Da, "1500", Some("kr")),
        ("2 million", Lang::En, "2000000", None),
        ("2 millioner", Lang::Da, "2000000", None),
        ("2 mio. kr.", Lang::Da, "2000000", Some("kr")),
        ("3 mia", Lang::Da, "3000000000", None),
        ("2 billion", Lang::En, "2000000000", None),
        ("5 hundred", Lang::En, "500", None),
        ("$2 million", Lang::En, "2000000", Some("USD")),
    ] {
        assert_eq!(one(t, l), amount(v, cur), "{t}");
    }
    // The language does not matter for the words both read alike.
    assert_eq!(one("1,5 tusind", Lang::En), amount("1500", None));
    // Danish `billion` is 10^12: it is not read as an English billion.
    let v = find_literals("2 billion", Lang::Da).unwrap();
    assert_eq!(v[0].lit, Literal::Integer(2));
    assert_eq!((v[0].start, v[0].end), (0, 1));
}

// ------------------------------------- plan 49 T4: units, fractions, periods ----

fn nums(t: &str, l: Lang) -> Vec<Decimal> {
    find_numbers(t, l).into_iter().map(|x| x.2).collect()
}

#[test]
fn unit_tokens_are_not_numbers() {
    assert_eq!(nums("12 m² and 3 m2", Lang::En), vec![d("12"), d("3")]);
    assert_eq!(nums("5 KM2 og 7 dm³", Lang::Da), vec![d("5"), d("7")]);
    assert!(find_literals("m2 Klinker", Lang::Da).unwrap().is_empty());
    let v = find_literals("12 m² and 3 cm³", Lang::En).unwrap();
    assert_eq!(
        v.iter().map(|l| l.lit.clone()).collect::<Vec<_>>(),
        vec![Literal::Integer(12), Literal::Integer(3)]
    );
    for t in UNIT_TOKENS {
        assert!(is_unit_token(t), "{t}");
        assert!(is_unit_token(&t.to_uppercase()), "{t}");
    }
    for t in ["m", "m7", "m22", "km", "2", "m2x", "mm2"] {
        assert!(!is_unit_token(t), "{t}");
    }
    // A number glued to a unit stays glued: its digits are still numbers.
    assert!(!find_numbers("10m2", Lang::En).is_empty());
    assert!(find_literals("10m2", Lang::En).unwrap().is_empty());
    // Not a whole token: still a number.
    assert_eq!(nums("xm2", Lang::En), vec![d("2")]);
    assert!(find_literals("xm²", Lang::En).is_err());
}

#[test]
fn fractions_parse() {
    let first = |t: &str| find_literals(t, Lang::En).unwrap()[0].clone();
    let l = first("½ kg");
    assert_eq!((l.start, l.end, l.lit), (0, "½".len(), amount("0.5", None)));
    assert_eq!(first("1½").lit, amount("1.5", None));
    assert_eq!(first("1½ kg").lit, amount("1.5", None));
    assert_eq!(first("2¾").lit, amount("2.75", None));
    assert_eq!(first("¼").lit, amount("0.25", None));
    assert_eq!(first("¾ L").lit, amount("0.75", None));
    // `2 ¾` is two numbers side by side (the parameterizer refuses them).
    let v = find_literals("2 ¾", Lang::En).unwrap();
    assert_eq!(
        v.iter().map(|l| l.lit.clone()).collect::<Vec<_>>(),
        vec![Literal::Integer(2), amount("0.75", None)]
    );
    assert_eq!(nums("2 ¾", Lang::En), vec![d("2"), d("0.75")]);
    assert_eq!(nums("1½ kg", Lang::En), vec![d("1.5")]);
    // Every other non-ASCII digit still refuses.
    for t in ["⅓", "x½", "½½", "1,5½", "½2"] {
        let e = find_literals(t, Lang::En).unwrap_err();
        assert_eq!(e.why, "non-ASCII digit", "{t}");
    }
}

#[test]
fn fold_units_only_in_tokens() {
    assert_eq!(fold_units("m²"), "m2");
    assert_eq!(fold_units("12 m² og 3 CM³"), "12 m2 og 3 CM3");
    // `km³` is not on the closed list.
    assert_eq!(fold_units("3 km³"), "3 km³");
    assert_eq!(fold_units("cm³ dm³ km²"), "cm3 dm3 km2");
    for t in ["x ² y", "²", "m²x", "xm²", "m⁴"] {
        assert_eq!(fold_units(t), t, "{t}");
    }
}

#[test]
fn open_periods_are_found() {
    let one_open = |t: &str, l: Lang| {
        let v = find_open_periods(t, l);
        assert_eq!(v.len(), 1, "{t}: {v:?}");
        (t[v[0].start..v[0].end].to_string(), v[0].kind)
    };
    let cases: [(&str, Lang, &str, PeriodKind); 10] = [
        (
            "How many invoices in Q3?",
            Lang::En,
            "Q3",
            PeriodKind::Quarter(3),
        ),
        ("in h2", Lang::En, "h2", PeriodKind::Half(2)),
        (
            "i 3. kvartal",
            Lang::Da,
            "3. kvartal",
            PeriodKind::Quarter(3),
        ),
        (
            "i første kvartal",
            Lang::Da,
            "første kvartal",
            PeriodKind::Quarter(1),
        ),
        (
            "in the fourth quarter",
            Lang::En,
            "fourth quarter",
            PeriodKind::Quarter(4),
        ),
        (
            "i andet halvår",
            Lang::Da,
            "andet halvår",
            PeriodKind::Half(2),
        ),
        (
            "in the first half",
            Lang::En,
            "first half",
            PeriodKind::Half(1),
        ),
        (
            "in the second half?",
            Lang::En,
            "second half",
            PeriodKind::Half(2),
        ),
        ("in Q5", Lang::En, "Q5", PeriodKind::Quarter(5)),
        (
            "i 5. kvartal",
            Lang::Da,
            "5. kvartal",
            PeriodKind::Quarter(5),
        ),
    ];
    for (t, l, w, k) in cases {
        assert_eq!(one_open(t, l), (w.to_string(), k), "{t}");
    }
    for (t, l) in [
        ("Q3 2026", Lang::En),
        ("Q3 of 2026", Lang::En),
        ("andet kvartal 2025", Lang::Da),
        ("første halvår af 2024", Lang::Da),
        ("2025 Q2", Lang::En),
        ("last quarter", Lang::En),
        ("one quarter", Lang::En),
        ("Q50", Lang::En),
        ("AQ3", Lang::En),
    ] {
        assert!(find_open_periods(t, l).is_empty(), "{t}");
    }
}

#[test]
fn default_year_is_the_latest_ended() {
    let q = PeriodKind::Quarter;
    assert_eq!(default_year(q(3), "2026-11-18"), 2026);
    assert_eq!(default_year(q(4), "2026-11-18"), 2025);
    assert_eq!(default_year(q(3), "2026-10-01"), 2026);
    assert_eq!(default_year(q(3), "2026-09-30"), 2025);
    assert_eq!(default_year(q(4), "2026-12-31"), 2025);
    assert_eq!(default_year(q(1), "2026-04-01"), 2026);
    assert_eq!(default_year(PeriodKind::Half(2), "2026-11-18"), 2025);
    assert_eq!(default_year(PeriodKind::Half(1), "2026-07-01"), 2026);
    assert_eq!(default_year(PeriodKind::Half(1), "2026-06-30"), 2025);
}

#[test]
fn relative_periods_resolve() {
    let today = "2026-11-18";
    let r = |t: &str| relative_period(t, 0, Lang::En, today);
    let q3 = range("2026-07-01", "2026-10-01");
    assert_eq!(r("last quarter"), Some(("last quarter".len(), q3.clone())));
    assert_eq!(r("forrige kvartal?").map(|x| x.1), Some(q3.clone()));
    assert_eq!(
        r("this quarter").map(|x| x.1),
        Some(range("2026-10-01", "2027-01-01"))
    );
    assert_eq!(
        r("indeværende kvartal").map(|x| x.1),
        Some(range("2026-10-01", "2027-01-01"))
    );
    assert_eq!(
        r("sidste halvår").map(|x| x.1),
        Some(range("2026-01-01", "2026-07-01"))
    );
    assert_eq!(
        r("this half-year").map(|x| x.1),
        Some(range("2026-07-01", "2027-01-01"))
    );
    // With a year: the last quarter or half of that year.
    let t = "last quarter of 2025";
    assert_eq!(r(t), Some((t.len(), range("2025-10-01", "2026-01-01"))));
    assert_eq!(
        r("sidste halvår 2025").map(|x| x.1),
        Some(range("2025-07-01", "2026-01-01"))
    );
    // In January, the last quarter is in the year before.
    assert_eq!(
        relative_period("last quarter", 0, Lang::En, "2027-01-05").map(|x| x.1),
        Some(range("2026-10-01", "2027-01-01"))
    );
    // `of`/`af` or a number after it, without a year: no binding.
    for t in [
        "last quarter of the year",
        "sidste kvartal af året",
        "last quarter 10",
        "this quarter of 2025",
        "the quarter",
        "lastquarter",
    ] {
        assert_eq!(r(t), None, "{t}");
    }
    // Not at a word start.
    assert_eq!(relative_period("xlast quarter", 1, Lang::En, today), None);
}

// ------------------------------------- plan 49 T5: the number locale ----

fn with(text: &str, lang: Lang, locale: Option<NumberLocale>) -> Literal {
    let v = find_literals_with(text, lang, locale).unwrap();
    assert_eq!(v.len(), 1, "{text}: {v:?}");
    v[0].lit.clone()
}

#[test]
fn locale_reads_grouping() {
    use NumberLocale::{Da, En};
    // The locale decides, whatever the language.
    assert_eq!(
        with("over 10.000", Lang::En, Some(Da)),
        amount("10000", None)
    );
    assert_eq!(
        with("over 1.500 kr.", Lang::En, Some(Da)),
        amount("1500", Some("kr"))
    );
    assert_eq!(
        with("over 10,000", Lang::Da, Some(En)),
        amount("10000", None)
    );
    assert_eq!(with("over 1.500", Lang::Da, Some(En)), amount("1.5", None));
    assert_eq!(with("over 1,500", Lang::En, Some(Da)), amount("1.5", None));
    // No locale: the ambiguous number refuses (never a guess).
    let e = find_literals_with("over 10.000", Lang::En, None).unwrap_err();
    assert_eq!(e.why, AMBIGUOUS_NUMBER);
    assert_eq!((e.start, e.end), (5, 11));
    // The wrappers keep their meaning.
    assert_eq!(one("10.000", Lang::Da), amount("10000", None));
    assert!(find_literals_detected("10.000", Lang::Da).is_err());
}

#[test]
fn unambiguous_beats_locale() {
    use NumberLocale::{Da, En};
    assert_eq!(
        with("10.000,50", Lang::En, Some(En)),
        amount("10000.50", None)
    );
    assert_eq!(
        with("12,345.67", Lang::Da, Some(Da)),
        amount("12345.67", None)
    );
    assert_eq!(with("12,5", Lang::En, Some(En)), amount("12.5", None));
    assert_eq!(
        with("1234.567", Lang::Da, Some(Da)),
        amount("1234.567", None)
    );
    assert_eq!(
        with("1.234.567", Lang::En, Some(En)),
        amount("1234567", None)
    );
    assert_eq!(with("10 000", Lang::En, Some(Da)), amount("10000", None));
    for t in ["10.000,50", "12,345.67", "10 000", "3.14", "1.234.567"] {
        assert!(find_ambiguous(t).is_empty(), "{t}");
    }
}

#[test]
fn find_ambiguous_lists_both_readings() {
    let t = "between 1.500 and 10,000 kr. or $2,500";
    let a = find_ambiguous(t);
    assert_eq!(a.len(), 3, "{a:?}");
    assert_eq!(&t[a[0].start..a[0].end], "1.500");
    assert_eq!((a[0].grouping, a[0].decimal), (d("1500"), d("1.5")));
    assert_eq!(&t[a[1].start..a[1].end], "10,000");
    assert_eq!((a[1].grouping, a[1].decimal), (d("10000"), d("10")));
    assert_eq!(&t[a[2].start..a[2].end], "2,500");
    // Glued runs and dates are not numbers to read.
    assert!(find_ambiguous("address1.500 1.7.2026").is_empty());
}

#[test]
fn number_locale_serde_and_parse() {
    assert_eq!(NumberLocale::parse("da"), Some(NumberLocale::Da));
    assert_eq!(NumberLocale::parse("en"), Some(NumberLocale::En));
    assert_eq!(NumberLocale::parse("fr"), None);
    assert_eq!(NumberLocale::parse("DA"), None);
    assert_eq!(serde_json::to_string(&NumberLocale::Da).unwrap(), "\"da\"");
    assert_eq!(
        serde_json::from_str::<NumberLocale>("\"en\"").unwrap(),
        NumberLocale::En
    );
}
