//! Plan 44 T3: the question parameterizer and the local resolution steps
//! (spec §2.1.6, §2.1.7). Every name here is made up.

#[path = "fixtures.rs"]
mod fixtures;

use fixtures::Rng;
use saiife_shield::lang::{text_form_bad, PeriodKind};
use saiife_shield::lexicon::{build_lexicon, Lexicon, MAX_CANDIDATES};
use saiife_shield::ner::{DetectError, ListDetector, NameDetector, NameSpan, SpanLabel};
use saiife_shield::question::{
    answer, parameterize, parameterize_with, template_key, Answer, Draft, ParamOptions, Pending,
    Refusal, Step, NO_YEAR,
};
use saiife_shield::schema::{
    Bound, ColType, ColumnClass, ColumnInfo, Decimal, EntitySpec, Lang, ParamType, Schema,
    TableInfo,
};
use saiife_shield::snapshot::build_snapshot;
use saiife_shield::source::{Cell, SourceTable, VecSource};
use tempfile::TempDir;

const COLS: [(&str, ColType, ColumnClass); 5] = [
    ("id", ColType::Integer, ColumnClass::Identifier),
    ("first_name", ColType::Text, ColumnClass::Identifier),
    ("last_name", ColType::Text, ColumnClass::Identifier),
    ("city", ColType::Text, ColumnClass::Quasi),
    ("segment", ColType::Text, ColumnClass::Public),
];

fn schema(rows: u64) -> Schema {
    Schema {
        dataset: "crm".parse().unwrap(),
        tables: vec![TableInfo {
            name: "customers".into(),
            alias: None,
            rows,
            columns: COLS
                .iter()
                .map(|(n, ty, class)| ColumnInfo {
                    name: (*n).into(),
                    ty: *ty,
                    class: *class,
                    alias: None,
                })
                .collect(),
        }],
        entities: vec![EntitySpec {
            table: "customers".into(),
            key: "id".into(),
            names: vec!["first_name".into(), "last_name".into()],
            show: vec!["city".into()],
            word: "customer".into(),
            word_da: "kunde".into(),
        }],
        joins: vec![],
        row_keys: vec![],
    }
}

/// (first, last, city): ids 1, 2, 3, ... in order.
const PEOPLE: [(&str, &str, &str); 5] = [
    ("Anna", "Berg", "Aarhus"),
    ("Anna", "Berg", "Odense"),
    ("Søren", "Ærø", "Aalborg"),
    ("Freja", "Lund", "Esbjerg"),
    ("Ida", "Bo", "Odense"),
];
/// Mette Hansen is in the fixture more often than MAX_CANDIDATES.
const METTES: usize = 25;

struct Fx {
    _dir: TempDir,
    lex: Lexicon,
    schema: Schema,
}

fn fx() -> Fx {
    let mut names: Vec<(&str, &str, &str)> = PEOPLE.to_vec();
    names.extend(std::iter::repeat_n(("Mette", "Hansen", "Leeds"), METTES));
    fx_with(&names)
}

/// A fixture with these (first, last, city) rows: ids 1, 2, 3, ... in order.
fn fx_with(names: &[(&str, &str, &str)]) -> Fx {
    let rows: Vec<Vec<Cell>> = names
        .iter()
        .enumerate()
        .map(|(i, (f, l, c))| {
            vec![
                Cell::Int(i as i64 + 1),
                Cell::Text((*f).into()),
                Cell::Text((*l).into()),
                Cell::Text((*c).into()),
                // A public value with a digit in it (ruling P-29).
                Cell::Text(if *f == "Mette" { "B2B" } else { "retail" }.into()),
            ]
        })
        .collect();
    let n = rows.len() as u64;
    let mut src = VecSource {
        tables: vec![(
            SourceTable {
                name: "customers".into(),
                columns: COLS.iter().map(|c| c.0.to_string()).collect(),
            },
            rows,
        )],
    };
    let dir = tempfile::tempdir().unwrap();
    let ds = dir.path().join("ds");
    let info = build_snapshot(&mut src, &ds, &mut |_| {}).unwrap();
    let lexp = ds.join("lexicon.sqlite");
    let schema = schema(n);
    build_lexicon(&info.path, &schema, &lexp).unwrap();
    Fx {
        _dir: dir,
        lex: Lexicon::open(&lexp).unwrap(),
        schema,
    }
}

fn none() -> ListDetector {
    ListDetector::new(&[])
}

fn dec(s: &str) -> Decimal {
    Decimal::parse_plain(s).unwrap()
}

fn ready(s: Step) -> Draft {
    match s {
        Step::Ready(d) => d,
        other => panic!("expected Ready, got {other:?}"),
    }
}

fn ask(s: Step) -> Draft {
    match s {
        Step::Ask(d) => d,
        other => panic!("expected Ask, got {other:?}"),
    }
}

fn refusal(s: Step) -> Refusal {
    match s {
        Step::Refuse(r) => r,
        other => panic!("expected Refuse, got {other:?}"),
    }
}

fn customers() -> ParamType {
    ParamType::Entity {
        table: "customers".into(),
        word: "customer".into(),
    }
}

fn run(f: &Fx, q: &str, det: &dyn NameDetector) -> Step {
    parameterize(q, None, &f.schema, &f.lex, det).unwrap()
}

#[test]
fn simple_entity_and_amount() {
    let f = fx();
    let d = ready(run(
        &f,
        "What does Søren Ærø owe, and is it over 10 000?",
        &none(),
    ));
    // Ruling P-27 (was R44-1): the function words decide; a Danish name in
    // an English question leaves it English.
    assert_eq!(d.lang, Lang::En);
    assert_eq!(d.text, "What does :p1 owe, and is it over :p2?");
    assert_eq!(d.params.len(), 2);
    assert_eq!(d.params[0].name, "p1");
    assert_eq!(d.params[0].ty, customers());
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![3])));
    assert_eq!(d.params[0].display, "Søren Ærø, Aalborg (customer #3)");
    assert_eq!(d.params[1].name, "p2");
    assert_eq!(d.params[1].ty, ParamType::Amount);
    assert_eq!(d.params[1].bound, Some(Bound::Amount(dec("10000"))));
    assert_eq!(d.params[1].display, "10 000");
    assert!(d.pending.is_empty());
}

#[test]
fn two_matches_ask_pick() {
    let f = fx();
    let d = ask(run(&f, "What does Anna Berg owe?", &none()));
    assert_eq!(d.text, "What does :p1 owe?");
    match &d.pending[0] {
        Pending::Pick {
            param,
            word,
            candidates,
            too_many,
        } => {
            assert_eq!(param, "p1");
            assert_eq!(word, "customer");
            assert_eq!(candidates.len(), 2);
            assert!(!too_many);
            let keys: Vec<i64> = candidates.iter().map(|c| c.key).collect();
            assert_eq!(keys, vec![1, 2]);
        }
        other => panic!("expected Pick, got {other:?}"),
    }
    assert_eq!(d.params[0].bound, None);
    let d = ready(answer(d, Answer::Pick(2), &f.lex).unwrap());
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![2])));
    assert_eq!(d.params[0].display, "Anna Berg, Odense (customer #2)");
    assert_eq!(d.text, "What does :p1 owe?");
    assert!(d.pending.is_empty());
}

#[test]
fn pick_none_of_these_and_out_of_range() {
    let f = fx();
    let d = ask(run(&f, "What does Anna Berg owe?", &none()));
    match refusal(answer(d.clone(), Answer::Pick(0), &f.lex).unwrap()) {
        Refusal::NoMatch { word, written } => {
            assert_eq!(word, "customer");
            assert_eq!(written, "Anna Berg");
        }
        other => panic!("{other:?}"),
    }
    assert!(answer(d.clone(), Answer::Pick(3), &f.lex).is_err());
    // An answer of the wrong kind is a caller bug.
    assert!(answer(d.clone(), Answer::DidYouMean(1), &f.lex).is_err());
    assert!(answer(d, Answer::KeepName(true), &f.lex).is_err());
}

#[test]
fn too_many_lists_the_first_and_none_refuses() {
    let f = fx();
    let d = ask(run(&f, "What does Mette Hansen owe?", &none()));
    match &d.pending[0] {
        Pending::Pick {
            candidates,
            too_many,
            ..
        } => {
            assert!(*too_many);
            assert_eq!(candidates.len(), MAX_CANDIDATES);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        refusal(answer(d.clone(), Answer::Pick(0), &f.lex).unwrap()),
        Refusal::TooMany { word } if word == "customer"
    ));
    let d = ready(answer(d, Answer::Pick(MAX_CANDIDATES), &f.lex).unwrap());
    assert!(matches!(&d.params[0].bound, Some(Bound::Keys(k)) if k.len() == 1));
}

#[test]
fn no_match_refuses() {
    let f = fx();
    let det = ListDetector::new(&[("Zed Zulu", SpanLabel::Person)]);
    let d = ask(run(&f, "What does Zed Zulu owe?", &det));
    assert!(d.params.is_empty());
    match &d.pending[0] {
        Pending::KeepName { span, name } => {
            assert_eq!(name, "Zed Zulu");
            assert_eq!(*span, (10, 18));
        }
        other => panic!("{other:?}"),
    }
    match refusal(answer(d.clone(), Answer::KeepName(false), &f.lex).unwrap()) {
        Refusal::NameRefused { name } => assert_eq!(name, "Zed Zulu"),
        other => panic!("{other:?}"),
    }
    // After a verified touch the name stays as plain text.
    let d = ready(answer(d, Answer::KeepName(true), &f.lex).unwrap());
    assert_eq!(d.text, "What does Zed Zulu owe?");
    assert!(d.params.is_empty());
}

#[test]
fn typo_offers_did_you_mean() {
    let f = fx();
    let det = ListDetector::new(&[("Ana Berg", SpanLabel::Person)]);
    let d = ask(run(&f, "What does Ana Berg owe?", &det));
    assert_eq!(d.text, "What does :p1 owe?");
    match &d.pending[0] {
        Pending::DidYouMean {
            param,
            word,
            written,
            suggestions,
            more,
        } => {
            assert_eq!(word, "customer");
            assert_eq!(param, "p1");
            assert_eq!(written, "Ana Berg");
            assert_eq!(suggestions.len(), 1);
            assert_eq!(suggestions[0].display, "Anna Berg");
            assert!(!more);
        }
        other => panic!("{other:?}"),
    }
    // Yes: the suggestion resolves again, to the two Annas.
    let yes = ask(answer(d.clone(), Answer::DidYouMean(1), &f.lex).unwrap());
    match &yes.pending[0] {
        Pending::Pick { candidates, .. } => assert_eq!(candidates.len(), 2),
        other => panic!("{other:?}"),
    }
    let yes = ready(answer(yes, Answer::Pick(1), &f.lex).unwrap());
    assert_eq!(yes.params[0].bound, Some(Bound::Keys(vec![1])));
    assert_eq!(yes.params[0].ty, customers());
    // No: keeping the name as text needs the touch.
    let no = ask(answer(d, Answer::DidYouMean(0), &f.lex).unwrap());
    assert_eq!(no.text, "What does Ana Berg owe?");
    assert!(no.params.is_empty());
    assert!(matches!(&no.pending[0], Pending::KeepName { name, .. } if name == "Ana Berg"));
}

#[test]
fn typo_with_one_match_resolves_on_yes() {
    let f = fx();
    let det = ListDetector::new(&[("Sören Ærø", SpanLabel::Person)]);
    let d = ask(run(&f, "Hvad skylder Sören Ærø?", &det));
    assert_eq!(d.lang, Lang::Da);
    let d = ready(answer(d, Answer::DidYouMean(1), &f.lex).unwrap());
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![3])));
    assert_eq!(d.params[0].display, "Søren Ærø, Aalborg (kunde #3)");
    assert_eq!(d.text, "Hvad skylder :p1?");
}

#[test]
fn lowercase_danish_name_resolves() {
    let f = fx();
    let d = ready(run(&f, "hvad skylder søren ærø", &none()));
    assert_eq!(d.lang, Lang::Da);
    assert_eq!(d.text, "hvad skylder :p1");
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![3])));
    assert_eq!(d.params[0].display, "Søren Ærø, Aalborg (kunde #3)");
}

#[test]
fn danish_and_shorthand_literals() {
    let f = fx();
    let d = ready(
        parameterize(
            "over 10k i 3. kvartal 2026",
            Some(Lang::Da),
            &f.schema,
            &f.lex,
            &none(),
        )
        .unwrap(),
    );
    assert_eq!(d.text, "over :p1 i :p2");
    assert_eq!(d.params[0].ty, ParamType::Amount);
    assert_eq!(d.params[0].bound, Some(Bound::Amount(dec("10000"))));
    assert_eq!(d.params[1].ty, ParamType::DateRange);
    assert_eq!(
        d.params[1].bound,
        Some(Bound::DateRange("2026-07-01".into(), "2026-10-01".into()))
    );
    assert_eq!(d.params[1].display, "3. kvartal 2026");
}

#[test]
fn bad_literal_refuses() {
    let f = fx();
    let q = "invoices from 31 February 2026";
    match refusal(run(&f, q, &none())) {
        Refusal::BadLiteral { span, .. } => assert!(span.0 < span.1 && span.1 <= q.len()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn known_city_is_text_param() {
    let f = fx();
    let det = ListDetector::new(&[("Aarhus", SpanLabel::Location)]);
    let d = ready(run(&f, "customers in Aarhus", &det));
    assert_eq!(d.text, "customers in :p1");
    assert_eq!(
        d.params[0].ty,
        ParamType::Text {
            table: "customers".into(),
            column: "city".into()
        }
    );
    assert_eq!(d.params[0].bound, Some(Bound::Text("Aarhus".into())));
    assert_eq!(d.params[0].display, "Aarhus");
}

#[test]
fn unknown_city_stays_text() {
    let f = fx();
    let det = ListDetector::new(&[("Atlantis", SpanLabel::Location)]);
    let d = ready(run(&f, "customers in Atlantis", &det));
    assert_eq!(d.text, "customers in Atlantis");
    assert!(d.params.is_empty());
    assert!(d.pending.is_empty());
}

#[test]
fn org_span_overlapping_a_city_keeps_the_known_part_and_checks_the_rest() {
    let f = fx();
    // The detector marks "Aarhus Anna Berg" as one Person span: "Aarhus"
    // is claimed by the lexicon literal, "Anna Berg" by the entity; nothing
    // is left over.
    let det = ListDetector::new(&[("Aarhus Anna Berg", SpanLabel::Person)]);
    let d = ask(run(&f, "in Aarhus Anna Berg owes", &det));
    assert_eq!(d.text, "in :p1 :p2 owes");
    assert_eq!(d.pending.len(), 1);
    // A span partly over a literal: the rest ("Zed Zulu") is an unknown
    // Person, never silently dropped.
    let det = ListDetector::new(&[("2026 Zed Zulu", SpanLabel::Person)]);
    let d = ask(run(&f, "in 2026 Zed Zulu paid", &det));
    assert_eq!(d.text, "in :p1 Zed Zulu paid");
    match &d.pending[0] {
        Pending::KeepName { span, name } => {
            assert_eq!(name, "Zed Zulu");
            assert_eq!(&"in 2026 Zed Zulu paid"[span.0..span.1], "Zed Zulu");
        }
        other => panic!("{other:?}"),
    }
    // A Location remainder that is a known city becomes a text parameter.
    let det = ListDetector::new(&[("2026 Odense", SpanLabel::Location)]);
    let d = ready(run(&f, "in 2026 Odense", &det));
    assert_eq!(d.text, "in :p1 :p2");
    assert_eq!(d.params[1].bound, Some(Bound::Text("Odense".into())));
    // A detector span inside a literal is dropped.
    let det = ListDetector::new(&[("July", SpanLabel::Person)]);
    let d = ready(run(&f, "since 1 July 2026", &det));
    assert_eq!(d.text, "since :p1");
}

#[test]
fn several_pending_steps_in_question_order() {
    let f = fx();
    let det = ListDetector::new(&[("Zed Zulu", SpanLabel::Person)]);
    let d = ask(run(&f, "Did Anna Berg pay Zed Zulu over 500?", &det));
    assert_eq!(d.text, "Did :p1 pay Zed Zulu over :p2?");
    assert_eq!(d.pending.len(), 2);
    assert!(matches!(d.pending[0], Pending::Pick { .. }));
    let d = ask(answer(d, Answer::Pick(1), &f.lex).unwrap());
    assert_eq!(d.pending.len(), 1);
    assert!(matches!(d.pending[0], Pending::KeepName { .. }));
    let d = ready(answer(d, Answer::KeepName(true), &f.lex).unwrap());
    assert_eq!(d.text, "Did :p1 pay Zed Zulu over :p2?");
    // A bare number is an integer (T1); "10 000" above is an amount.
    assert_eq!(d.params[1].bound, Some(Bound::Integer(500)));
}

struct Failing(bool);
impl NameDetector for Failing {
    fn detect(&self, _: &str) -> Result<Vec<NameSpan>, DetectError> {
        if self.0 {
            Err(DetectError::Unavailable(
                "model at /secret/Anna Berg missing".into(),
            ))
        } else {
            Err(DetectError::Failed)
        }
    }
}

#[test]
fn detector_error_refuses() {
    let f = fx();
    for det in [Failing(true), Failing(false)] {
        match refusal(run(&f, "What does Søren Ærø owe?", &det)) {
            Refusal::Detector(why) => {
                assert!(!why.contains("Anna") && !why.contains("secret"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }
}

/// Returns the spans it was built with, whatever the text.
struct Fixed(Vec<(usize, usize)>);
impl NameDetector for Fixed {
    fn detect(&self, _: &str) -> Result<Vec<NameSpan>, DetectError> {
        Ok(self
            .0
            .iter()
            .map(|&(start, end)| NameSpan {
                start,
                end,
                label: SpanLabel::Person,
            })
            .collect())
    }
}

#[test]
fn bad_detector_spans_refuse() {
    let f = fx();
    let q = "Hvad skylder Søren Ærø?"; // ø at 14..16
    for spans in [
        vec![(15, 20)],         // starts inside ø
        vec![(13, 15)],         // ends inside ø
        vec![(13, 999)],        // out of range
        vec![(20, 13)],         // reversed
        vec![(5, 5)],           // empty
        vec![(0, 12), (5, 20)], // overlapping
        vec![(usize::MAX, 3)],  // nonsense
        vec![(3, usize::MAX)],  // nonsense
    ] {
        match refusal(run(&f, q, &Fixed(spans.clone()))) {
            Refusal::Detector(_) => {}
            other => panic!("{spans:?}: {other:?}"),
        }
    }
}

#[test]
fn case_folding_never_shifts_offsets() {
    // The Kelvin sign and ß change length when folded; the spans must
    // still point into the original.
    let f = fx();
    let q = "\u{212A}\u{212A} straße søren ærø, SØREN ÆRØ? ß";
    let d = ready(run(&f, q, &none()));
    // Plan 49 review round 4: the draft text is NFC (the Kelvin sign is K).
    assert_eq!(d.text, "KK straße :p1, :p2? ß");
    assert_eq!(d.original, q);
    let q = "Ze\u{301}lie Østby Anna Berg";
    let det = ListDetector::new(&[("Ze\u{301}lie Østby", SpanLabel::Person)]);
    let d = ask(run(&f, q, &det));
    assert_eq!(d.text, "Zélie Østby :p1");
    assert!(
        matches!(&d.pending[0], Pending::KeepName { name, .. } if name == "Ze\u{301}lie Østby")
    );
    // Owner decision 5: İ (Latin Extended-A) is in the outgoing letter
    // set; it lowercases to two chars, and the spans still point into the
    // original.
    let q = "İİİ søren ærø";
    let d = ready(run(&f, q, &none()));
    assert_eq!(d.text, "İİİ :p1");
    assert_eq!(&q[d.param_spans[0].1..d.param_spans[0].2], "søren ærø");
    // Owner ruling O-1: ẞ (Latin Extended Additional) and the look-alike
    // ı are outside it.
    for (q, bad) in [("straße søren ærø? ẞ", "ẞ"), ("İİİ søren ærø ı", "ı")] {
        match refusal(run(&f, q, &none())) {
            Refusal::BadLiteral { span, why } => {
                assert_eq!(why, TEXT_FORM_LOCAL, "{q}");
                let at = q.find(bad).unwrap();
                assert_eq!(span, (at, at + bad.len()), "{q}");
            }
            other => panic!("{q}: {other:?}"),
        }
    }
}

#[test]
fn template_key_matches_across_names() {
    let f = fx();
    let a = ask(run(&f, "What  does Anna Berg owe?", &none()));
    let a = ready(answer(a, Answer::Pick(1), &f.lex).unwrap());
    let s = ready(run(&f, "what does Søren Ærø owe", &none()));
    let (ka, ta) = template_key(&a);
    let (ks, ts) = template_key(&s);
    assert_eq!(ka, "what does :p1 owe");
    assert_eq!(ka, ks);
    assert_eq!(ta, vec!["entity:customers".to_string()]);
    assert_eq!(ta, ts);
}

#[test]
fn debug_hides_names_and_text() {
    let f = fx();
    let det = ListDetector::new(&[
        ("Zed Zulu", SpanLabel::Person),
        ("Ana Berg", SpanLabel::Person),
    ]);
    let d = ask(run(&f, "Did Anna Berg pay Zed Zulu 500?", &det));
    let ready_d = ready(run(&f, "What does Søren Ærø owe in Aarhus?", &none()));
    let typo = ask(run(&f, "What does Ana Berg owe?", &det));
    let keep = ask(answer(typo.clone(), Answer::DidYouMean(0), &f.lex).unwrap());
    let refused = answer(keep.clone(), Answer::KeepName(false), &f.lex).unwrap();
    let nomatch = answer(d.clone(), Answer::Pick(0), &f.lex).unwrap();
    let texts = [
        format!("{d:?}"),
        format!("{:?}", Step::Ask(d.clone())),
        format!("{ready_d:?}"),
        format!("{typo:?}"),
        format!("{keep:?}"),
        format!("{refused:?}"),
        format!("{nomatch:?}"),
        format!("{:?}", d.pending),
        format!("{:?}", typo.pending),
        format!("{:?}", Answer::Pick(1)),
    ];
    for t in &texts {
        for bad in [
            "Anna", "Berg", "Zed", "Zulu", "Søren", "Ærø", "Aarhus", "Odense", "500", "Ana",
        ] {
            assert!(!t.contains(bad), "{bad} in {t}");
        }
    }
    assert!(texts[0].contains("Pick"), "{}", texts[0]);
}

// ------------------------------------------------- never panics (S-1) ----

const PIECES: &[&str] = &[
    "Anna Berg",
    "søren ærø",
    "SØREN ÆRØ",
    "Mette Hansen",
    "Aarhus",
    "Ærøskøbing",
    "İ",
    "\u{212A}",
    "ß",
    "ẞ",
    "e\u{301}",
    "\u{301}",
    "A\u{30a}",
    "שלום",
    "مرحبا",
    "\u{202E}",
    "😀",
    "👩‍👩‍👧",
    "10 000",
    "10.000,50",
    "15k",
    "kr. 500",
    "500 NOK",
    "3%",
    "2026-07-01",
    "1. juli 2026",
    "Q3 2026",
    "3. kvartal 2026",
    "twenty-one",
    "enogtyve",
    "tre",
    "three",
    "١٢٣",
    "½",
    "５",
    " ",
    "  ",
    ",",
    "?",
    "-",
    "'",
    "\t",
    "\n",
    "what does",
    "hvad skylder",
    "owe",
    "over",
    "Zed Zulu",
    "Ana Berg",
    "B2B",
    "address2",
    "abc12",
    "12abc",
    "10,000",
    "1.500",
    "$5abc",
    "-500",
];

fn random_question(r: &mut Rng) -> String {
    let n = 1 + r.below(10) as usize;
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(r.pick(PIECES));
        if r.below(3) > 0 {
            s.push(' ');
        }
    }
    s
}

/// Random spans: in range or not, on boundaries or not, overlapping or not.
struct Chaos(std::sync::Mutex<Rng>);
impl NameDetector for Chaos {
    fn detect(&self, text: &str) -> Result<Vec<NameSpan>, DetectError> {
        let mut r = self.0.lock().unwrap();
        if r.below(20) == 0 {
            return Err(DetectError::Failed);
        }
        let n = r.below(4) as usize;
        let lim = text.len() as u64 + 4;
        let labels = [
            SpanLabel::Person,
            SpanLabel::Org,
            SpanLabel::Location,
            SpanLabel::Misc,
        ];
        Ok((0..n)
            .map(|_| {
                let a = r.below(lim) as usize;
                let b = a + r.below(lim) as usize;
                NameSpan {
                    start: a,
                    end: b,
                    label: labels[r.below(4) as usize],
                }
            })
            .collect())
    }
}

/// Spans of whole tokens only, on boundaries, sometimes overlapping a
/// literal or an entity.
struct Words(std::sync::Mutex<Rng>);
impl NameDetector for Words {
    fn detect(&self, text: &str) -> Result<Vec<NameSpan>, DetectError> {
        let mut r = self.0.lock().unwrap();
        let mut out = Vec::new();
        let mut at = 0;
        for w in text.split(' ') {
            let start = at;
            at += w.len() + 1;
            if !w.is_empty() && r.below(3) == 0 {
                out.push(NameSpan {
                    start,
                    end: start + w.len(),
                    label: if r.below(2) == 0 {
                        SpanLabel::Person
                    } else {
                        SpanLabel::Location
                    },
                });
            }
        }
        Ok(out)
    }
}

/// Outcomes of the generated questions, so an all-`Err` regression fails.
#[derive(Default, Debug)]
struct Tally {
    parsed: usize,
    asked: usize,
    answered_ready: usize,
    /// Refused locally for a character out of the firewall's text form.
    form_refused: usize,
}

fn check(step: Result<Step, saiife_shield::ShieldError>, f: &Fx, r: &mut Rng, t: &mut Tally) {
    let Ok(mut step) = step else { return };
    if matches!(
        step,
        Step::Refuse(Refusal::BadLiteral {
            why: TEXT_FORM_LOCAL,
            ..
        })
    ) {
        t.form_refused += 1;
    }
    if !matches!(step, Step::Refuse(_)) {
        t.parsed += 1;
    }
    if matches!(step, Step::Ask(_)) {
        t.asked += 1;
    }
    let mut answered = false;
    // Walk the answers to the end: every step is Ok or Err, never a panic.
    for _ in 0..8 {
        let d = match step {
            Step::Ask(d) => d,
            Step::Ready(d) => {
                // Review round 4: a draft never fails the firewall's form.
                assert_eq!(text_form_bad(&d.text), None, "{:?}", d.text);
                let (k, _) = template_key(&d);
                assert!(!k.ends_with('?'));
                for (i, p) in d.params.iter().enumerate() {
                    assert_eq!(p.name, format!("p{}", i + 1));
                    assert!(p.bound.is_some());
                    assert!(d.text.contains(&format!(":{}", p.name)));
                }
                if answered {
                    t.answered_ready += 1;
                }
                return;
            }
            Step::Refuse(_) => return,
        };
        assert_eq!(text_form_bad(&d.text), None, "{:?}", d.text);
        let (a, past_list) = match &d.pending[0] {
            Pending::Pick { candidates, .. } => {
                let n = r.below(candidates.len() as u64 + 2) as usize;
                (Answer::Pick(n), n > candidates.len())
            }
            Pending::DidYouMean { suggestions, .. } => {
                let n = r.below(suggestions.len() as u64 + 2) as usize;
                (Answer::DidYouMean(n), n > suggestions.len())
            }
            Pending::KeepName { .. } => (Answer::KeepName(r.below(2) == 0), false),
            Pending::PeriodYear { .. } => {
                let y = [None, Some(2025), Some(999)][r.below(3) as usize];
                (Answer::PeriodYear(y), false)
            }
            Pending::NumberReading { .. } => {
                let n = r.below(4) as usize;
                (Answer::NumberReading(n), n > 2)
            }
            Pending::ScaleReading { .. } => {
                let n = r.below(4) as usize;
                (Answer::ScaleReading(n), n > 2)
            }
            // `answer` takes only 0 here (plan 49 T9a); n > 0 is
            // `answer_row_order`'s.
            Pending::RowOrder { .. } => {
                let n = r.below(2) as usize;
                (Answer::RowOrder(n), n > 0)
            }
        };
        answered = true;
        match answer(d, a, &f.lex) {
            Ok(s) => step = s,
            // Only a pick past the list is a caller error here: a draft
            // made by `parameterize` always answers.
            Err(e) => {
                assert!(past_list, "{a:?}: {e}");
                return;
            }
        }
    }
}

#[test]
fn never_panics_on_arbitrary_text() {
    let f = fx();
    let mut r = Rng::new(0x5EED_0044);
    let chaos = Chaos(std::sync::Mutex::new(Rng::new(7)));
    let words = Words(std::sync::Mutex::new(Rng::new(11)));
    let list = ListDetector::new(&[
        ("Zed Zulu", SpanLabel::Person),
        ("Ana Berg", SpanLabel::Person),
        ("Aarhus", SpanLabel::Location),
        ("İ", SpanLabel::Misc),
        ("ß", SpanLabel::Org),
    ]);
    let mut t = Tally::default();
    for i in 0..600 {
        let q = random_question(&mut r);
        let lang = match i % 3 {
            0 => None,
            1 => Some(Lang::En),
            _ => Some(Lang::Da),
        };
        let det: &dyn NameDetector = match i % 3 {
            0 => &chaos,
            1 => &words,
            _ => &list,
        };
        let step = parameterize(&q, lang, &f.schema, &f.lex, det);
        check(step, &f, &mut r, &mut t);
    }
    // Raw random code points, including lone combining marks and controls.
    for _ in 0..200 {
        let n = r.below(24) as usize;
        let q: String = (0..n)
            .filter_map(|_| char::from_u32(r.below(0x3_0000) as u32))
            .collect();
        let step = parameterize(&q, None, &f.schema, &f.lex, &chaos);
        check(step, &f, &mut r, &mut t);
    }
    // A floor: most generated questions parse, many ask, and answers lead
    // to Ready drafts. (Random pieces often put two literals side by side
    // or beside a period word, which the split-meaning rules refuse.)
    // Review round 4: the Hebrew, Arabic, lone combining mark and
    // fullwidth digit pieces now refuse locally by design (text form), so
    // the floors are lower and those refusals have a floor of their own.
    // Owner ruling O-1 (plan 49 T5): the `İ` and `ẞ` pieces refuse too.
    assert!(
        t.parsed >= 130 && t.asked >= 40 && t.answered_ready >= 12 && t.form_refused >= 50,
        "{t:?}"
    );
}

// ------------------------------------------- Draft is public data (P-16) ----

#[test]
fn typed_param_token_refuses() {
    let f = fx();
    for (q, tok) in [
        ("What does :p9 owe?", ":p9"),
        ("What does Søren Ærø owe :P1", ":P1"),
        ("x:p12y", ":p12"),
    ] {
        match refusal(run(&f, q, &none())) {
            Refusal::BadLiteral { span, .. } => assert_eq!(&q[span.0..span.1], tok),
            other => panic!("{q}: {other:?}"),
        }
    }
    // `:p` without a digit after it is fine.
    let d = ready(run(&f, "ratio :p and :pa", &none()));
    assert_eq!(d.text, "ratio :p and :pa");
}

#[test]
fn did_you_mean_no_renumbers_and_maps_the_span() {
    let f = fx();
    let det = ListDetector::new(&[("Ana Berg", SpanLabel::Person)]);
    // A bound entity before the typo (its written text is not in the draft)
    // and an integer after it.
    let q = "Søren Ærø paid Ana Berg 500 and Ana Berg";
    let d = ask(run(&f, q, &det));
    assert_eq!(d.text, ":p1 paid :p2 :p3 and :p4");
    let d = ask(answer(d, Answer::DidYouMean(0), &f.lex).unwrap());
    assert_eq!(d.text, ":p1 paid Ana Berg :p2 and :p3");
    let names: Vec<&str> = d.params.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["p1", "p2", "p3"]);
    assert_eq!(d.params[1].bound, Some(Bound::Integer(500)));
    match &d.pending[0] {
        Pending::KeepName { span, name } => {
            assert_eq!(name, "Ana Berg");
            let at = q.find("Ana Berg").unwrap();
            assert_eq!(*span, (at, at + 8));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(&d.pending[1], Pending::DidYouMean { param, .. } if param == "p3"));
    let d = ask(answer(d, Answer::KeepName(true), &f.lex).unwrap());
    let d = ask(answer(d, Answer::DidYouMean(0), &f.lex).unwrap());
    assert_eq!(d.text, ":p1 paid Ana Berg :p2 and Ana Berg");
    match &d.pending[0] {
        Pending::KeepName { span, .. } => assert_eq!(*span, (q.len() - 8, q.len())),
        other => panic!("{other:?}"),
    }
    let d = ready(answer(d, Answer::KeepName(true), &f.lex).unwrap());
    assert_eq!(d.params.len(), 2);
}

/// A later task builds a draft as a struct literal and answers it.
#[test]
fn hand_made_draft_answers() {
    use saiife_shield::lexicon::Candidate;
    use saiife_shield::schema::Param;
    let f = fx();
    let anna = |key: i64, city: &str| Candidate {
        key,
        table: "customers".into(),
        display: "Anna Berg".into(),
        show: vec![("city".into(), city.into())],
    };
    let d = Draft {
        lang: Lang::En,
        original: "Anna Berg over 10".into(),
        text: ":p1 over :p2".into(),
        params: vec![
            Param {
                name: "p1".into(),
                ty: customers(),
                bound: None,
                display: "Anna Berg".into(),
                role: None,
            },
            Param {
                name: "p2".into(),
                ty: ParamType::Integer,
                bound: Some(Bound::Integer(10)),
                display: "10".into(),
                role: None,
            },
        ],
        param_spans: vec![],
        pending: vec![Pending::Pick {
            param: "p1".into(),
            word: "customer".into(),
            candidates: vec![anna(1, "Aarhus"), anna(2, "Odense")],
            too_many: false,
        }],
    };
    assert_eq!(
        template_key(&d),
        (
            ":p1 over :p2".to_string(),
            vec!["entity:customers".to_string(), "integer".to_string()]
        )
    );
    let r = ready(answer(d.clone(), Answer::Pick(2), &f.lex).unwrap());
    assert_eq!(r.params[0].bound, Some(Bound::Keys(vec![2])));
    assert_eq!(r.params[0].display, "Anna Berg, Odense (customer #2)");

    // Inconsistent drafts are errors, never panics.
    let mut bad: Vec<Draft> = Vec::new();
    let mut x = d.clone();
    x.text = ":p1 over 10".into(); // :p2 missing
    bad.push(x);
    let mut x = d.clone();
    x.text = ":p2 over :p1".into(); // out of order
    bad.push(x);
    let mut x = d.clone();
    x.text = ":p1 over :p2 :p3".into(); // extra
    bad.push(x);
    let mut x = d.clone();
    x.text = ":P1 over :p2".into();
    bad.push(x);
    let mut x = d.clone();
    x.text = ":p01 over :p2".into();
    bad.push(x);
    let mut x = d.clone();
    x.params[1].name = "p7".into();
    bad.push(x);
    let mut x = d.clone();
    x.params[0].bound = Some(Bound::Keys(vec![1])); // pending names a bound param
    bad.push(x);
    let mut x = d.clone();
    x.pending.clear(); // an unbound param nobody asks about
    x.pending.push(Pending::KeepName {
        span: (0, 4),
        name: "Anna".into(),
    });
    bad.push(x);
    let mut x = d.clone();
    if let Pending::Pick { param, .. } = &mut x.pending[0] {
        *param = "p9".into();
    }
    bad.push(x);
    let mut x = d.clone();
    x.pending.push(Pending::KeepName {
        span: (1, 99),
        name: "nna".into(),
    });
    bad.push(x);
    let mut x = d.clone();
    x.pending.push(Pending::KeepName {
        span: (0, 4),
        name: "Zed".into(),
    });
    bad.push(x);
    for (i, x) in bad.into_iter().enumerate() {
        assert!(answer(x, Answer::Pick(1), &f.lex).is_err(), "case {i}");
    }

    // DidYouMean "no" on a hand-made draft: the name goes back, mapped
    // through the verbatim text around the parameters.
    let d = Draft {
        lang: Lang::En,
        original: "10 to Ana Berg, 10".into(),
        text: ":p1 to :p2, :p3".into(),
        params: vec![
            Param {
                name: "p1".into(),
                ty: ParamType::Integer,
                bound: Some(Bound::Integer(10)),
                display: "10".into(),
                role: None,
            },
            Param {
                name: "p2".into(),
                ty: customers(),
                bound: None,
                display: "Ana Berg".into(),
                role: None,
            },
            Param {
                name: "p3".into(),
                ty: ParamType::Integer,
                bound: Some(Bound::Integer(10)),
                display: "10".into(),
                role: None,
            },
        ],
        param_spans: vec![],
        pending: vec![Pending::DidYouMean {
            param: "p2".into(),
            word: "customer".into(),
            written: "Ana Berg".into(),
            suggestions: vec![anna(1, "Aarhus")],
            more: false,
        }],
    };
    let k = ask(answer(d.clone(), Answer::DidYouMean(0), &f.lex).unwrap());
    assert_eq!(k.text, ":p1 to Ana Berg, :p2");
    assert!(matches!(&k.pending[0], Pending::KeepName { span, .. } if *span == (6, 14)));
    // A written name that is not in the original cannot be put back.
    let mut x = d.clone();
    if let Pending::DidYouMean { written, .. } = &mut x.pending[0] {
        *written = "Zed Zulu".into();
    }
    assert!(answer(x, Answer::DidYouMean(0), &f.lex).is_err());
    // A suggestion from another table than the param's type.
    let mut x = d;
    x.params[1].ty = ParamType::Entity {
        table: "orders".into(),
        word: "order".into(),
    };
    assert!(answer(x, Answer::DidYouMean(1), &f.lex).is_err());
}

// ---------------------------------------- final review fix wave (I1, I3) ----

#[test]
fn danish_name_in_english_question_never_binds_ten() {
    // Ruling P-27: function words decide (English), and `10,000` with an
    // auto-detected language is ambiguous: never Amount 10 by a guess. Plan
    // 49 T5 (R49-5): the user is asked which reading they mean.
    let f = fx();
    let q = "What does Søren Ærø owe, and is it over 10,000?";
    let d = ask(run(&f, q, &none()));
    match &d.pending[0] {
        Pending::NumberReading {
            param,
            written,
            readings,
        } => {
            assert_eq!(param, "p2");
            assert_eq!(written, "10,000");
            assert_eq!(*readings, [dec("10000"), dec("10")]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(d.params[1].bound, None);
    // An explicit language keeps today's reading.
    let d = ready(parameterize(q, Some(Lang::Da), &f.schema, &f.lex, &none()).unwrap());
    assert_eq!(d.lang, Lang::Da);
    assert_eq!(d.params[1].bound, Some(Bound::Amount(dec("10.000"))));
    let d = ready(parameterize(q, Some(Lang::En), &f.schema, &f.lex, &none()).unwrap());
    assert_eq!(d.params[1].bound, Some(Bound::Amount(dec("10000"))));
    // Two separators are not ambiguous.
    let d = ready(run(&f, "What does Søren Ærø owe over 10.000,50?", &none()));
    assert_eq!(d.lang, Lang::En);
    assert_eq!(d.params[1].bound, Some(Bound::Amount(dec("10000.50"))));
    // A Danish question with the same name stays Danish.
    let d = ready(run(&f, "hvad skylder søren ærø", &none()));
    assert_eq!(d.lang, Lang::Da);
}

#[test]
fn digits_glued_to_words_stay_text() {
    // Ruling P-29.
    let f = fx();
    let d = ready(run(&f, "customers with an empty address2", &none()));
    assert_eq!(d.text, "customers with an empty address2");
    assert!(d.params.is_empty());
    for q in ["customers in abc12", "customers in 12abc", "weight 15kg"] {
        let d = ready(run(&f, q, &none()));
        assert_eq!(d.text, q);
        assert!(d.params.is_empty(), "{q}");
    }
    // A public value with a digit is a text parameter, not `B:p1B`.
    let det = ListDetector::new(&[("B2B", SpanLabel::Misc)]);
    let d = ready(run(&f, "customers in segment B2B", &det));
    assert_eq!(d.text, "customers in segment :p1");
    assert_eq!(
        d.params[0].ty,
        ParamType::Text {
            table: "customers".into(),
            column: "segment".into()
        }
    );
    assert_eq!(d.params[0].bound, Some(Bound::Text("B2B".into())));
    // The allowed suffixes still make literals.
    let d = ready(run(&f, "over 15k on the 3rd", &none()));
    assert_eq!(d.text, "over :p1 on the :p2");
}

#[test]
fn minus_sign_stays_in_the_text() {
    let f = fx();
    let d = ready(run(&f, "balance under -500", &none()));
    assert_eq!(d.text, "balance under -:p1");
    assert_eq!(d.params[0].ty, ParamType::Integer);
    assert_eq!(d.params[0].bound, Some(Bound::Integer(500)));
}

// ------------------------------- plan 44 follow-up: bench item 1 (meaning) ----

use saiife_shield::question::{
    DECOMPOSED, FORMAT_CHAR, ONE_SCALE_TWO_NUMBERS, SIDE_BY_SIDE, TEXT_FORM_LOCAL, UNBOUND_WORD,
};

/// The closed word list the parameterizer must never leave beside a `:pN`
/// (with `of`/`af`/`the` skipped): a period, an ordinal, a fraction or a
/// scale word. A copy, so the test does not trust the code's own list.
const SPLIT_WORDS: &[&str] = &[
    "quarter",
    "quarters",
    "kvartal",
    "kvartaler",
    "kvartalet",
    "half",
    "halves",
    "halvår",
    "halvåret",
    "halvdel",
    "halvdelen",
    "semester",
    "h1",
    "h2",
    "q1",
    "q2",
    "q3",
    "q4",
    "first",
    "second",
    "third",
    "fourth",
    "første",
    "anden",
    "andet",
    "tredje",
    "fjerde",
    "halv",
    "halvanden",
    "kvart",
    "hundred",
    "thousand",
    "thousands",
    "million",
    "millions",
    "billion",
    "hundrede",
    "tusind",
    "tusinde",
    "millioner",
    "milliard",
    "milliarder",
    "mio",
    "mia",
    "bn",
    "mn",
    "k",
    "dozen",
    "dusin",
];

/// True when a split word sits beside a parameter in `text`.
fn split_beside_param(text: &str) -> bool {
    let toks: Vec<String> = text
        .split(|c: char| !(c.is_alphanumeric() || c == ':'))
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .filter(|w| !matches!(w.as_str(), "of" | "af" | "the"))
        .collect();
    toks.windows(2).any(|w| {
        let p = |s: &str| s.starts_with(":p");
        (p(&w[0]) && SPLIT_WORDS.contains(&w[1].as_str()))
            || (p(&w[1]) && SPLIT_WORDS.contains(&w[0].as_str()))
            || (p(&w[0]) && p(&w[1]))
    })
}

fn bad_literal_why(s: Step) -> &'static str {
    match refusal(s) {
        Refusal::BadLiteral { why, .. } => why,
        other => panic!("expected BadLiteral, got {other:?}"),
    }
}

/// The bench's three WRONG answers (naive planner), en and da: each binds
/// as one parameter of the right value.
#[test]
fn bench_cases_bind_as_one_parameter() {
    let f = fx();
    let h1 = Bound::DateRange("2024-01-01".into(), "2024-07-01".into());
    let q2 = Bound::DateRange("2025-04-01".into(), "2025-07-01".into());
    let cases: [(&str, &str, ParamType, &Bound); 8] = [
        (
            "Hvad var omsætningen i første halvår 2024?",
            "Hvad var omsætningen i :p1?",
            ParamType::DateRange,
            &h1,
        ),
        (
            "What was the revenue in the first half of 2024?",
            "What was the revenue in the :p1?",
            ParamType::DateRange,
            &h1,
        ),
        (
            "What was the revenue in H1 2024?",
            "What was the revenue in :p1?",
            ParamType::DateRange,
            &h1,
        ),
        (
            "What was the revenue in the second quarter of 2025?",
            "What was the revenue in the :p1?",
            ParamType::DateRange,
            &q2,
        ),
        (
            "Hvad var omsætningen i andet kvartal 2025?",
            "Hvad var omsætningen i :p1?",
            ParamType::DateRange,
            &q2,
        ),
        (
            "Hvad var omsætningen i 2025 Q2?",
            "Hvad var omsætningen i :p1?",
            ParamType::DateRange,
            &q2,
        ),
        (
            "How many invoices are over 1,5 thousand?",
            "How many invoices are over :p1?",
            ParamType::Amount,
            &Bound::Amount(dec("1500")),
        ),
        (
            "Hvor mange fakturaer er over 1,5 tusind kr.?",
            "Hvor mange fakturaer er over :p1?",
            ParamType::Amount,
            &Bound::Amount(dec("1500")),
        ),
    ];
    for (q, text, ty, bound) in cases {
        let d = ready(run(&f, q, &none()));
        assert_eq!(d.text, text, "{q}");
        assert_eq!(d.params.len(), 1, "{q}");
        assert_eq!(d.params[0].ty, ty, "{q}");
        assert_eq!(d.params[0].bound.as_ref(), Some(bound), "{q}");
        assert!(!split_beside_param(&d.text), "{q}");
    }
}

/// Fail closed: a period, ordinal, fraction or scale word the literal does
/// not cover, beside a parameter, refuses the question.
#[test]
fn an_unbound_period_ordinal_or_scale_word_refuses() {
    let f = fx();
    // Plan 49 R49-3: an ordinal period with no year is a year prompt now
    // (`open_quarter_prompts`), and `the last quarter of 2024` binds as Q4
    // 2024 (`relative_period_with_year`).
    for q in [
        // A year beside a period it does not cover.
        "What was the revenue per quarter 2024?",
        "What was the revenue in Q1-Q2 2024?",
        // A fraction beside a scale: `half :p1` (= a million).
        "Which customers owe more than half a million?",
        // A scale word the language does not read (Danish billion = 10^12).
        "Hvilke kunder skylder mere end 2 billioner kr.?",
        "Which customers owe more than 2 bn?",
    ] {
        assert_eq!(bad_literal_why(run(&f, q, &none())), UNBOUND_WORD, "{q}");
    }
    // A detected language that does not read the ordinal: `første` stays
    // text beside the year (fail closed, never a whole-year range).
    let q = "første halvår 2024";
    let s = parameterize(q, Some(Lang::En), &f.schema, &f.lex, &none()).unwrap();
    assert_eq!(bad_literal_why(s), UNBOUND_WORD);
}

#[test]
fn numbers_side_by_side_refuse() {
    let f = fx();
    for q in [
        // Review F1: an ordinal before digits is a number (fail closed).
        // T7 (R49-4): `the first 10` is a row count; `second` is not in
        // the closed list of row-count shapes.
        "Show the second 10 customers",
        "What was the revenue in 2023/2024?",
        "Who has number 010203-4560?",
        "Hvad var omsætningen i uge 12 2024?",
    ] {
        assert_eq!(bad_literal_why(run(&f, q, &none())), SIDE_BY_SIDE, "{q}");
    }
    // Plan 49 T5: a scale word for two numbers is a ScaleReading prompt
    // (`scale_reading_prompts`); a shared unit or period still refuses.
    for q in [
        "Which customers owe between 10 and 20 percent?",
        "What was the revenue in the 1st and 2nd quarter 2025?",
    ] {
        assert_eq!(
            bad_literal_why(run(&f, q, &none())),
            ONE_SCALE_TWO_NUMBERS,
            "{q}"
        );
    }
}

/// What must keep working: numbers next to ordinary words, lists, ranges
/// with both ends written out.
#[test]
fn ordinary_numbers_still_bind() {
    let f = fx();
    for (q, text) in [
        (
            "Which customers owe between 1 million and 2 million?",
            "Which customers owe between :p1 and :p2?",
        ),
        (
            "What was the revenue in the last 3 months?",
            "What was the revenue in the last :p1 months?",
        ),
        (
            "What was the revenue in 2023, 2024 and 2025?",
            "What was the revenue in :p1, :p2 and :p3?",
        ),
        (
            "Hvad var omsætningen i 3. kvartal 2026?",
            "Hvad var omsætningen i :p1?",
        ),
        (
            "What was the revenue per quarter in 2024?",
            "What was the revenue per quarter in :p1?",
        ),
        (
            "Which customers owe more than 10 000 in 2024?",
            "Which customers owe more than :p1 in :p2?",
        ),
    ] {
        let d = ready(run(&f, q, &none()));
        assert_eq!(d.text, text, "{q}");
    }
}

/// The property, over many phrasings: a draft never holds a split word or
/// a second number beside a `:pN`; it binds or it refuses.
#[test]
fn never_a_split_over_phrasings() {
    let f = fx();
    let periods = [
        "første halvår 2024",
        "første halvår",
        "andet halvår af 2024",
        "2. halvår 2024",
        "first half of 2024",
        "the first half 2024",
        "second half",
        "H1 2024",
        "2024 H2",
        "the second quarter of 2025",
        "second quarter",
        "andet kvartal 2025",
        "fjerde kvartal",
        "Q2 of 2025",
        "2025 Q1",
        "2025 Q1 2026",
        "last quarter of 2024",
        "1,5 thousand",
        "1,5 tusind",
        "2 million",
        "2 millioner kr.",
        "half a million",
        "en halv million",
        "1 and 2 million",
        "a quarter of a million",
        "2 billion",
        "tre kvart million",
        "the first 10",
    ];
    for p in periods {
        for q in [
            format!("What was the revenue in {p}?"),
            format!("Hvad var omsætningen i {p}?"),
            format!("Which customers owe more than {p}?"),
        ] {
            match run(&f, &q, &none()) {
                Step::Ready(d) | Step::Ask(d) => {
                    assert!(!split_beside_param(&d.text), "{q} -> split");
                }
                Step::Refuse(_) => {}
            }
        }
    }
}

/// Review fixes (bench item 1): more ways a meaning could split, each
/// refused.
#[test]
fn review_split_cases_refuse() {
    let f = fx();
    for q in [
        // A period code, a filler word, then the year.
        "What was the revenue in Q2 in 2025?",
        "What was the revenue for H1 FY 2024?",
        // Month ranges.
        "What was the revenue in jan-mar 2024?",
        "What was the revenue from January to March 2024?",
        "Hvad var omsætningen fra 1. januar til 31. marts 2024?",
        // Two ordinals or codes sharing one period.
        "What was the revenue in the 1st and 2nd quarter 2025?",
        "Hvad var omsætningen i første og andet halvår 2024?",
        "What was the revenue in Q1 and Q2 2024?",
        // A number word of the other language beside a number.
        "Ørsted revenue over two 2024",
        // Brackets.
        "What was the revenue in H1 (2024)?",
        // Abbreviations and ordinal months.
        "Hvad var omsætningen i 2. kvt. 2024?",
        "What was the revenue in the 2nd qtr 2025?",
        "What was the revenue in the 3rd month of 2024?",
        "Hvilke kunder skylder over 2 bln?",
        // A bare scale word with a number word before it.
        "Which customers owe more than 3 dozen?",
        // A unit on one end of a range.
        "Which customers owe between 10 and 20 percent?",
        "Which customers owe 100 to 200 kr?",
    ] {
        match run(&f, q, &none()) {
            Step::Refuse(Refusal::BadLiteral { .. }) => {}
            Step::Ready(d) | Step::Ask(d) => panic!("{q} -> {:?}", d.params),
            other => panic!("{q} -> {other:?}"),
        }
    }
}

/// Review fixes: what binds instead of splitting.
#[test]
fn review_binding_cases() {
    let f = fx();
    // A decomposed å in `halvår` hides the period word: refused.
    assert_eq!(
        bad_literal_why(run(
            &f,
            "Hvad var omsætningen i første halva\u{30a}r 2024?",
            &none(),
        )),
        DECOMPOSED
    );
    // A bare scale word after a fraction is no number: nothing is split.
    for q in [
        "Hvilke kunder skylder mere end en halv million?",
        "Hvilke kunder skylder mere end halvanden million?",
    ] {
        assert!(ready(run(&f, q, &none())).params.is_empty(), "{q}");
    }
    // A number word the detected language does not read is no parameter
    // (`two` beside a bare `million`): nothing is split.
    let d = ready(run(&f, "Ørsted revenue over two million", &none()));
    assert!(d.params.is_empty());
    // `2 mill. kr.` and `2 mln` are one amount.
    let d = ready(run(&f, "Which customers owe over 2 mln?", &none()));
    assert_eq!(d.params[0].bound, Some(Bound::Amount(dec("2000000"))));
    let d = ready(run(&f, "Hvilke kunder skylder over 2 mill. kr.?", &none()));
    assert_eq!(d.text, "Hvilke kunder skylder over :p1?");
    assert_eq!(d.params[0].bound, Some(Bound::Amount(dec("2000000"))));
    // A bare scale word is not a number: no parameter.
    let d = ready(run(
        &f,
        "Hvilke kunder skylder flere millioner kr.?",
        &none(),
    ));
    assert!(d.params.is_empty());
    // A cardinal is not an ordinal: `one quarter of 2025` is not Q1.
    match run(&f, "What was one quarter of 2025 revenue?", &none()) {
        Step::Refuse(Refusal::BadLiteral { why, .. }) => assert_eq!(why, UNBOUND_WORD),
        other => panic!("{other:?}"),
    }
    // A plain count of months still binds.
    let d = ready(run(
        &f,
        "What was the revenue in the last 3 months?",
        &none(),
    ));
    assert_eq!(d.text, "What was the revenue in the last :p1 months?");
}

// ------------------------------- plan 49 T4: units, fractions, periods ----

fn run_on(f: &Fx, q: &str, today: &str) -> Step {
    let o = ParamOptions {
        lang: None,
        today: today.into(),
        number_locale: None,
        row_order_prompt: false,
    };
    parameterize_with(q, &o, &f.schema, &f.lex, &none()).unwrap()
}

fn date_range(a: &str, b: &str) -> Option<Bound> {
    Some(Bound::DateRange(a.into(), b.into()))
}

/// The `PeriodYear` step of a draft: (param, written, kind, default year).
fn period_year(d: &Draft) -> (String, String, PeriodKind, u32) {
    match &d.pending[0] {
        Pending::PeriodYear {
            param,
            written,
            kind,
            default_year,
        } => (param.clone(), written.clone(), *kind, *default_year),
        other => panic!("expected PeriodYear, got {other:?}"),
    }
}

#[test]
fn units_and_fractions_bind() {
    let f = fx();
    let d = ready(run(&f, "Hvor mange m² Klinker over 12 m2?", &none()));
    assert_eq!(d.text, "Hvor mange m2 Klinker over :p1 m2?");
    assert_eq!(d.params.len(), 1);
    assert_eq!(d.params[0].bound, Some(Bound::Integer(12)));
    let d = ready(run(&f, "Which orders weigh over 1½ kg?", &none()));
    assert_eq!(d.text, "Which orders weigh over :p1 kg?");
    assert_eq!(d.params[0].bound, Some(Bound::Amount(dec("1.5"))));
    let d = ready(run(&f, "Which orders hold under ¾ L?", &none()));
    assert_eq!(d.params[0].bound, Some(Bound::Amount(dec("0.75"))));
    // `2 ¾` with a space is two numbers side by side.
    assert_eq!(
        bad_literal_why(run(&f, "Which orders weigh over 2 ¾ kg?", &none())),
        SIDE_BY_SIDE
    );
    // A lone `²` and `⅓` still refuse.
    for q in ["Which areas are over 12 ²?", "Which orders hold ⅓ L?"] {
        assert_eq!(
            bad_literal_why(run(&f, q, &none())),
            "non-ASCII digit",
            "{q}"
        );
    }
}

#[test]
fn open_quarter_prompts() {
    let f = fx();
    let d = ask(run_on(&f, "How many invoices in Q3?", "2026-11-18"));
    assert_eq!(d.text, "How many invoices in :p1?");
    assert_eq!(d.params.len(), 1);
    assert_eq!(d.params[0].ty, ParamType::DateRange);
    assert_eq!(d.params[0].bound, None);
    assert_eq!(
        period_year(&d),
        ("p1".into(), "Q3".into(), PeriodKind::Quarter(3), 2026)
    );
    let r = ready(answer(d.clone(), Answer::PeriodYear(Some(2026)), &f.lex).unwrap());
    assert_eq!(r.text, "How many invoices in :p1?");
    assert_eq!(r.params[0].bound, date_range("2026-07-01", "2026-10-01"));
    assert!(
        r.params[0].display.contains("2026"),
        "{}",
        r.params[0].display
    );
    // A typed year binds that year.
    let r = ready(answer(d.clone(), Answer::PeriodYear(Some(2024)), &f.lex).unwrap());
    assert_eq!(r.params[0].bound, date_range("2024-07-01", "2024-10-01"));
    // A year out of range refuses.
    for y in [999, 9999] {
        assert!(matches!(
            answer(d.clone(), Answer::PeriodYear(Some(y)), &f.lex).unwrap(),
            Step::Refuse(Refusal::BadLiteral { .. })
        ));
    }
    // Danish forms ask too, in question order with other steps.
    for (q, w, k) in [
        (
            "Hvor mange fakturaer i 3. kvartal?",
            "3. kvartal",
            PeriodKind::Quarter(3),
        ),
        (
            "Hvor mange fakturaer i første kvartal?",
            "første kvartal",
            PeriodKind::Quarter(1),
        ),
        (
            "Hvor mange fakturaer i andet halvår?",
            "andet halvår",
            PeriodKind::Half(2),
        ),
        (
            "How many invoices in the first half?",
            "first half",
            PeriodKind::Half(1),
        ),
        ("How many invoices in H1?", "H1", PeriodKind::Half(1)),
    ] {
        let d = ask(run_on(&f, q, "2026-11-18"));
        let (p, written, kind, _) = period_year(&d);
        assert_eq!((p.as_str(), written.as_str(), kind), ("p1", w, k), "{q}");
        assert!(!split_beside_param(&d.text), "{q}");
    }
    // The prompt hides what the user wrote in Debug.
    let d = ask(run_on(&f, "How many invoices in Q3?", "2026-11-18"));
    let dbg = format!("{:?}", d.pending[0]);
    assert!(dbg.contains("PeriodYear") && !dbg.contains("Q3"), "{dbg}");
    assert_eq!(
        format!("{:?}", Answer::PeriodYear(Some(2026))),
        "PeriodYear(Some(2026))"
    );
}

#[test]
fn period_default_on_boundaries() {
    let f = fx();
    for (q, today, want) in [
        ("How many invoices in Q3?", "2026-10-01", 2026),
        ("How many invoices in Q3?", "2026-09-30", 2025),
        ("How many invoices in Q4?", "2026-12-31", 2025),
        ("How many invoices in Q4?", "2026-11-18", 2025),
        ("Hvor mange fakturaer i andet halvår?", "2026-11-18", 2025),
        ("Hvor mange fakturaer i første halvår?", "2026-11-18", 2026),
    ] {
        let d = ask(run_on(&f, q, today));
        assert_eq!(period_year(&d).3, want, "{q} on {today}");
    }
}

#[test]
fn relative_period_with_year() {
    let f = fx();
    for (q, text, want) in [
        (
            "What was the revenue in the last quarter of 2025?",
            "What was the revenue in the :p1?",
            date_range("2025-10-01", "2026-01-01"),
        ),
        (
            "Hvad var omsætningen i sidste kvartal 2025?",
            "Hvad var omsætningen i :p1?",
            date_range("2025-10-01", "2026-01-01"),
        ),
        (
            "Hvad var omsætningen i sidste halvår 2025?",
            "Hvad var omsætningen i :p1?",
            date_range("2025-07-01", "2026-01-01"),
        ),
    ] {
        let d = ready(run_on(&f, q, "2026-11-18"));
        assert_eq!(d.text, text, "{q}");
        assert_eq!(d.params.len(), 1, "{q}");
        assert_eq!(d.params[0].ty, ParamType::DateRange, "{q}");
        assert_eq!(d.params[0].bound, want, "{q}");
    }
}

#[test]
fn relative_periods_bind() {
    let f = fx();
    for (q, want) in [
        (
            "How many invoices in the last quarter?",
            date_range("2026-07-01", "2026-10-01"),
        ),
        (
            "Hvor mange fakturaer i dette kvartal?",
            date_range("2026-10-01", "2027-01-01"),
        ),
        (
            "Hvor mange fakturaer i sidste halvår?",
            date_range("2026-01-01", "2026-07-01"),
        ),
        (
            "How many invoices this quarter?",
            date_range("2026-10-01", "2027-01-01"),
        ),
        (
            "Hvor mange fakturaer i forrige kvartal?",
            date_range("2026-07-01", "2026-10-01"),
        ),
        (
            "Hvor mange fakturaer i indeværende kvartal?",
            date_range("2026-10-01", "2027-01-01"),
        ),
    ] {
        let d = ready(run_on(&f, q, "2026-11-18"));
        assert_eq!(d.params.len(), 1, "{q}");
        assert_eq!(d.params[0].bound, want, "{q}");
        assert!(d.params[0].display.contains("2026"), "{q}");
    }
    // No year, `of` or number after it, but `of the year`: no binding,
    // refuses locally: the cloud never resolves a relative period with its
    // own clock (review F3).
    for q in [
        "How many invoices in the last quarter of the year?",
        "Hvor mange fakturaer i sidste kvartal af året?",
        "How many invoices in this quarter of 2025?",
    ] {
        assert_eq!(
            bad_literal_why(run_on(&f, q, "2026-11-18")),
            UNBOUND_WORD,
            "{q}"
        );
    }
    // A number after it: the period word beside it refuses.
    assert!(matches!(
        run_on(
            &f,
            "How many invoices in the last quarter 10?",
            "2026-11-18"
        ),
        Step::Refuse(Refusal::BadLiteral { .. })
    ));
    // A bad `today` is an error, never a guess.
    let o = ParamOptions {
        lang: None,
        today: "2026-13-01".into(),
        number_locale: None,
        row_order_prompt: false,
    };
    assert!(parameterize_with("in Q3", &o, &f.schema, &f.lex, &none()).is_err());
}

#[test]
fn declined_year_refuses() {
    let f = fx();
    let q = "How many invoices in Q3?";
    let d = ask(run_on(&f, q, "2026-11-18"));
    let at = q.find("Q3").unwrap();
    match answer(d, Answer::PeriodYear(None), &f.lex).unwrap() {
        Step::Refuse(Refusal::BadLiteral { span, why }) => {
            assert_eq!(why, NO_YEAR);
            assert_eq!(NO_YEAR, "no year given");
            assert_eq!(span, (at, at + 2));
        }
        other => panic!("{other:?}"),
    }
    // A wrong kind of answer is an error.
    let d = ask(run_on(&f, q, "2026-11-18"));
    assert!(answer(d, Answer::Pick(1), &f.lex).is_err());
}

#[test]
fn bad_open_period_refuses() {
    let f = fx();
    for q in [
        "How many invoices in Q5?",
        "Hvor mange fakturaer i 5. kvartal?",
        "How many invoices in H3?",
    ] {
        assert!(
            matches!(
                run_on(&f, q, "2026-11-18"),
                Step::Refuse(Refusal::BadLiteral { .. })
            ),
            "{q}"
        );
    }
}

#[test]
fn followup_forms_unchanged() {
    let f = fx();
    let today = "2026-11-18";
    for (q, want) in [
        (
            "Hvad var omsætningen i første halvår 2024?",
            date_range("2024-01-01", "2024-07-01"),
        ),
        (
            "What was the revenue in H1 2024?",
            date_range("2024-01-01", "2024-07-01"),
        ),
        (
            "What was the revenue in the second quarter of 2025?",
            date_range("2025-04-01", "2025-07-01"),
        ),
        (
            "Hvad var omsætningen i 2025 Q2?",
            date_range("2025-04-01", "2025-07-01"),
        ),
        (
            "Hvad var omsætningen i Q2 af 2025?",
            date_range("2025-04-01", "2025-07-01"),
        ),
        (
            "How many invoices are over 1,5 thousand?",
            Some(Bound::Amount(dec("1500"))),
        ),
    ] {
        let d = ready(run_on(&f, q, today));
        assert_eq!(d.params.len(), 1, "{q}");
        assert_eq!(d.params[0].bound, want, "{q}");
    }
    for q in [
        "What was the revenue in Q2 in 2025?",
        "What was the revenue for H1 FY 2024?",
        "What was the revenue in Q1 and Q2 2024?",
        "What was the revenue in H1 (2024)?",
        "Hvad var omsætningen i første og andet halvår 2024?",
        "What was the revenue in the 3rd month of 2024?",
        "What was one quarter of 2025 revenue?",
    ] {
        assert!(
            matches!(
                run_on(&f, q, today),
                Step::Refuse(Refusal::BadLiteral { .. })
            ),
            "{q}"
        );
    }
}

// ----------------------------------------- plan 49 T4 review fix round 1 ----

/// F2: spans and `original` refer to the question as written; only
/// `text` holds the folded unit.
#[test]
fn spans_point_into_the_question() {
    let f = fx();
    let q = "Area m² over ⅓";
    let at = q.find('⅓').unwrap();
    match run_on(&f, q, "2026-11-18") {
        Step::Refuse(Refusal::BadLiteral { span, .. }) => {
            assert_eq!(span, (at, at + '⅓'.len_utf8()))
        }
        other => panic!("{other:?}"),
    }
    let q = "Hvor mange m² Klinker over 12 m2?";
    let d = ready(run_on(&f, q, "2026-11-18"));
    assert_eq!(d.original, q);
    assert_eq!(d.text, "Hvor mange m2 Klinker over :p1 m2?");
    // A declined year after a unit: the span is the period's bytes in the
    // question as written.
    let q = "How many m² in Q3?";
    let d = ask(run_on(&f, q, "2026-11-18"));
    assert_eq!(d.original, q);
    let at = q.find("Q3").unwrap();
    match answer(d, Answer::PeriodYear(None), &f.lex).unwrap() {
        Step::Refuse(Refusal::BadLiteral { span, why }) => {
            assert_eq!((span, why), ((at, at + 2), NO_YEAR))
        }
        other => panic!("{other:?}"),
    }
}

// ------------------------------- plan 49 T4 round 3: no ordinal exemption ----

/// An ordinal word is a number, as before T4: bound or refused, never left
/// as text. Inside a period or date literal it is part of that literal.
#[test]
fn ordinal_word_alone_is_a_number() {
    let f = fx();
    let today = "2026-11-18";
    for (q, word) in [
        ("Hvad skylder en anden kunde i Odense?", "anden"),
        ("What does the second customer in Odense owe?", "second"),
        ("Hvem er den første kunde?", "første"),
        (
            "Hvor mange fakturaer har en anden status end betalt?",
            "anden",
        ),
    ] {
        never_text(run_on(&f, q, today), q, word);
    }
    let d = ready(run_on(&f, "Hvad skylder en anden kunde i Odense?", today));
    assert!(d.params.iter().any(|p| p.bound == Some(Bound::Integer(2))));
    let d = ready(run_on(
        &f,
        "Hvad var omsætningen i andet kvartal 2025?",
        today,
    ));
    assert_eq!(d.params[0].bound, date_range("2025-04-01", "2025-07-01"));
    let d = ready(run_on(&f, "Hvad skete der 2. juni 2025?", today));
    assert_eq!(d.params[0].bound, Some(Bound::Date("2025-06-02".into())));
    assert_eq!(
        bad_literal_why(run_on(&f, "What happened in the second month?", today)),
        UNBOUND_WORD
    );
    for q in [
        "Hvad skylder en anden 2025?",
        "Show the second 10 customers",
        "Hvad skylder den femte 500 kr?",
    ] {
        assert_eq!(bad_literal_why(run_on(&f, q, today)), SIDE_BY_SIDE, "{q}");
    }
}

/// `q` is refused, or `word` is not in the draft's text.
fn never_text(s: Step, q: &str, word: &str) {
    match s {
        Step::Refuse(_) => {}
        Step::Ready(d) | Step::Ask(d) => {
            assert!(
                !d.text.contains(word),
                "{q} left {word} as text: {:?}",
                d.params
            )
        }
    }
}

/// Every bypass of the old lexical exemption (rounds 1-3), where the
/// parameterizer can reach it: bound or refused, never text.
#[test]
fn ordinal_bypasses_never_text() {
    let f = fx();
    let today = "2026-11-18";
    for (q, word) in [
        ("Hvad skylder kunden den anden", "anden"),
        ("Hvad skylder kunde nummer tredje?", "tredje"),
        ("Who owes the second.", "second"),
        ("Hvad skylder kunde fjerde-7?", "fjerde"),
        ("Hvad skylder kunde anden-7?", "anden"),
        ("Hvad skylder anden kunde-7?", "anden"),
        ("Hvad skylder kunde nummer #. tredje?", "tredje"),
        ("Hvad skylder kunde № tredje?", "tredje"),
        ("Hvad skylder kunde ＃tredje?", "tredje"),
        ("Hvad skylder kunde nummer tredje i Odense?", "tredje"),
        ("Hvad skylder kunde nummer: tredje i Odense?", "tredje"),
        (
            "What was the revenue in the second fiscal quarter?",
            "second",
        ),
        (
            "What was the revenue in the second fiscal-quarter?",
            "second",
        ),
        (
            "What was the revenue in the second fiscal/calendar quarter?",
            "second",
        ),
        (
            "What was the revenue in the second of our most recent fiscal quarters?",
            "second",
        ),
        ("Hvad var omsætningen i andet regnskabsår?", "andet"),
        ("Hvad var omsætningen i andet kv. 2025?", "andet"),
        ("Hvad var omsætningen i anden md.?", "anden"),
        ("Hvad var omsætningen for kvartal anden i Odense?", "anden"),
        ("Hvad var omsætningen i første hele kvartal?", "første"),
        ("Hvad stod der i anden kvartalsrapport?", "anden"),
        ("Hvad skylder anden af de fem kunder?", "anden"),
    ] {
        never_text(run_on(&f, q, today), q, word);
    }
}

/// A format character (soft hyphen, zero-width space or joiner, BOM, bidi
/// control) refuses the question up front.
#[test]
fn format_chars_refuse() {
    let f = fx();
    for q in [
        "Hvad skylder an\u{ad}den kunde?",
        "Hvad skylder an\u{200b}den kunde?",
        "Hvad skylder an\u{200d}den kunde?",
        "What was the second quar\u{ad}ter?",
        "\u{feff}Hvad skylder Anna Berg?",
        "Hvad skylder \u{202e}Anna Berg?",
    ] {
        assert_eq!(
            bad_literal_why(run_on(&f, q, "2026-11-18")),
            FORMAT_CHAR,
            "{q}"
        );
    }
    let q = "Hvad skylder an\u{ad}den kunde?";
    match run_on(&f, q, "2026-11-18") {
        Step::Refuse(Refusal::BadLiteral { span, .. }) => {
            let at = q.find('\u{ad}').unwrap();
            assert_eq!(span, (at, at + 2));
        }
        other => panic!("{other:?}"),
    }
    // A decomposed question with an ordinal refuses as decomposed.
    assert_eq!(
        bad_literal_why(run_on(
            &f,
            "Hvad var omsætningen i andet halva\u{30a}r?",
            "2026-11-18"
        )),
        DECOMPOSED
    );
}

// ------------------------------------------- review round 4: text form ----

/// The draft text is the NFC question with every run of whitespace one
/// plain space: a decomposed letter or a no-break space never reaches the
/// firewall's form check.
#[test]
fn draft_text_is_nfc_with_plain_spaces() {
    let f = fx();
    let d = ready(run(
        &f,
        "what does Søren Ærø owe to Bjo\u{308}rn A\u{30a}s",
        &none(),
    ));
    assert_eq!(d.text, "what does :p1 owe to Björn Ås");
    assert_eq!(text_form_bad(&d.text), None);
    let d = ready(run(&f, "what\u{a0}does Søren Ærø owe\u{202f}?", &none()));
    assert_eq!(d.text, "what does :p1 owe ?");
    assert_eq!(text_form_bad(&d.text), None);
    let d = ready(run(&f, "what\u{2007}does Søren Ærø\u{3000}owe", &none()));
    assert_eq!(d.text, "what does :p1 owe");
    // Owner decision 2026-12-03 (signable allowlist): the only whitespace
    // that leaves is ' ', so a tab, a line break, the Ogham space and the
    // line separator are folded like any other space.
    let d = ready(run(
        &f,
        "what\tdoes\u{1680}Søren Ærø\nowe\r\u{2028}?",
        &none(),
    ));
    assert_eq!(d.text, "what does :p1 owe ?");
    assert_eq!(text_form_bad(&d.text), None);
    // A run of whitespace is one space (the app's showable text has no
    // double space).
    let d = ready(run(&f, "what  does\r\n\u{a0}Søren Ærø \t owe?", &none()));
    assert_eq!(d.text, "what does :p1 owe?");
}

/// A character the firewall would refuse is refused here, with a local
/// reason and its span in the question: an ellipsis, a micro sign, an
/// invisible joiner or variation selector, small caps, Lisu, Greek.
#[test]
fn odd_characters_refuse_locally() {
    let f = fx();
    for (q, bad) in [
        ("what does Søren Ærø owe…", "…"),
        ("what does Søren Ærø owe in µg", "µ"),
        ("what does Søren Ærø owe in 2ª", "ª"),
        ("Hvad skylder an\u{34f}den kunde?", "\u{34f}"),
        ("Hvad skylder an\u{fe0f}den kunde?", "\u{fe0f}"),
        ("Hvad skylder an\u{e0100}den kunde?", "\u{e0100}"),
        ("Hvad skylder an\u{180b}den kunde?", "\u{180b}"),
        ("Hvad skylder an\u{2800}den kunde?", "\u{2800}"),
        ("Hvad skylder an\u{3164}den kunde?", "\u{3164}"),
        ("Hvad skylder ᴀɴᴅᴇɴ kunde?", "ᴀ"),
        ("Hvad skylder den ᴛʀᴇᴅᴊᴇ kunde?", "ᴛ"),
        ("Hvad skylder ꓝꓲꓣꓢꓔ kunde?", "ꓝ"),
        ("Who is the δεύτερος customer?", "δ"),
        ("what does Søren Ærø owe in kΩ", "Ω"),
        // Owner decision 2026-12-03: outgoing text is exactly the signable
        // charset, so symbols and punctuation outside it refuse too.
        ("what does Søren Ærø owe in €", "€"),
        ("what does Søren Ærø owe – today", "–"),
        ("what does Søren Ærø owe at 5 °C", "°"),
        ("what does Søren Ærø owe in «kroner»", "«"),
        ("what does Søren Ærø owe in 5 × 2", "×"),
        ("what does Søren Ærø owe in 5 ¢", "¢"),
        ("what does Søren Ærø owe in ¿", "¿"),
        // The span is right after a multi-byte whitespace folds to ' '.
        ("what\u{3000}does Søren Ærø owe in €", "€"),
        ("what\u{85}\u{2028} does Søren Ærø owe in €", "€"),
    ] {
        match run_on(&f, q, "2026-11-18") {
            Step::Refuse(Refusal::BadLiteral { span, why }) => {
                assert_eq!(why, TEXT_FORM_LOCAL, "{q}");
                let at = q.find(bad).unwrap();
                assert_eq!(span, (at, at + bad.len()), "{q}");
            }
            other => panic!("{q}: {other:?}"),
        }
    }
    // Composed Danish and Latin-1 letters pass.
    for q in [
        "what does Søren Ærø owe in Århus",
        "what does Søren Ærø owe in café Müller, Straße Øst",
    ] {
        let d = ready(run(&f, q, &none()));
        assert_eq!(text_form_bad(&d.text), None, "{q}");
    }
    // Owner decision 5 (2026-12-02): Latin Extended-A letters pass (the
    // signable charset), the look-alikes ı and ĸ do not.
    for q in [
        "what does Søren Ærø owe in café Müller, Straße Œuvre",
        "what does Søren Ærø owe in œuvre",
        "what does Łukasz owe in Łódź",
        "what does Søren Ærø owe in łódź",
    ] {
        let d = ready(run(&f, q, &none()));
        assert_eq!(text_form_bad(&d.text), None, "{q}");
    }
    // Owner ruling O-1 (R13): look-alikes, Latin Extended-B and Additional
    // letters and other scripts are refused locally, like the firewall
    // would.
    for (q, bad) in [
        ("what does the fırst customer owe", "ı"),
        ("what was the revenue in the third ĸvartal", "ĸ"),
        // Review of decision 5 (I1): a disguised number or period word.
        ("what does Søren Ærø owe in ŧwo", "ŧwo"),
        ("what does Søren Ærø owe in fíve", "fíve"),
        ("what does Søren Ærø owe in the łast months", "łast"),
        ("what does Søren Ærø owe in \u{430}rhus", "\u{430}"),
        ("what does the fıve customer owe", "ı"),
        ("what does Søren Ærø owe in \u{1c0}x", "\u{1c0}"),
        ("what does Søren Ærø owe in \u{1bc}x", "\u{1bc}"),
        ("what does Søren Ærø owe in \u{1bd}x", "\u{1bd}"),
        ("what does Søren Ærø owe in \u{1b7}x", "\u{1b7}"),
        ("what does Søren Ærø owe in \u{222}x", "\u{222}"),
        ("what does Søren Ærø owe in ẞ", "ẞ"),
    ] {
        match run_on(&f, q, "2026-11-18") {
            Step::Refuse(Refusal::BadLiteral { span, why }) => {
                assert_eq!(why, TEXT_FORM_LOCAL, "{q}");
                let at = q.find(bad).unwrap();
                assert_eq!(span, (at, at + bad.len()), "{q}");
            }
            other => panic!("{q}: {other:?}"),
        }
    }
}

/// A DidYouMean "no" puts the written name back in its draft form, and
/// refuses locally when that would fail the firewall's form check.
#[test]
fn did_you_mean_no_folds_the_written_name() {
    use saiife_shield::lexicon::Candidate;
    use saiife_shield::schema::Param;
    let f = fx();
    let mk = |original: &str, written: &str| Draft {
        lang: Lang::En,
        original: original.into(),
        text: "who is :p1".into(),
        params: vec![Param {
            name: "p1".into(),
            ty: customers(),
            bound: None,
            display: written.into(),
            role: None,
        }],
        param_spans: vec![],
        pending: vec![Pending::DidYouMean {
            param: "p1".into(),
            word: "customer".into(),
            written: written.into(),
            suggestions: vec![Candidate {
                key: 1,
                table: "customers".into(),
                display: "Anna Berg".into(),
                show: vec![],
            }],
            more: false,
        }],
    };
    let d = ask(answer(
        mk("who is Ana\u{a0}Berg", "Ana\u{a0}Berg"),
        Answer::DidYouMean(0),
        &f.lex,
    )
    .unwrap());
    assert_eq!(d.text, "who is Ana Berg");
    let q = "who is Ana Berg…";
    match answer(mk(q, "Ana Berg…"), Answer::DidYouMean(0), &f.lex).unwrap() {
        Step::Refuse(Refusal::BadLiteral { span, why }) => {
            assert_eq!(why, TEXT_FORM_LOCAL);
            let at = q.find('…').unwrap();
            assert_eq!(span, (at, at + 3));
        }
        other => panic!("{other:?}"),
    }
}

/// Review round 4 (H4): `twentieth` and `hundredth` are ordinal words too.
#[test]
fn twentieth_and_hundredth_are_numbers() {
    let f = fx();
    for q in [
        "Who is the twentieth customer?",
        "Who is the hundredth customer?",
        "Hvad skylder den twentieth kunde?",
        "Hvad skylder den hundredth kunde?",
    ] {
        let w = if q.contains("hundredth") {
            "hundredth"
        } else {
            "twentieth"
        };
        never_text(run_on(&f, q, "2026-11-18"), q, w);
    }
}

// ------------------------------- plan 49 T3: nicknames, did you mean ----

/// (first, last, city): ids 1, 2, 3, ... in order. Made-up names.
const NICKS: [(&str, &str, &str); 10] = [
    ("Robert", "Ravn", "Aarhus"),
    ("Bob", "Juhl", "Odense"),
    ("Lars", "Højer", "Aalborg"),
    ("Katrine", "Lindqvist", "Esbjerg"),
    ("Margrethe", "Øhlenschlæger", "Odense"),
    ("Sara", "Linde", "Aarhus"),
    ("Sara", "Lindh", "Odense"),
    ("Sara", "Lindt", "Vejle"),
    ("Thomas", "Krog", "Aarhus"),
    ("Thomas", "Krog", "Odense"),
];

fn nicks() -> Fx {
    fx_with(&NICKS)
}

fn person(name: &str) -> ListDetector {
    ListDetector::new(&[(name, SpanLabel::Person)])
}

/// The names offered for `written` in "How much does <written> owe?".
fn offered(f: &Fx, written: &str) -> (Draft, Vec<String>, bool) {
    let d = ask(run(
        f,
        &format!("How much does {written} owe?"),
        &person(written),
    ));
    match &d.pending[0] {
        Pending::DidYouMean {
            param,
            word,
            written: w,
            suggestions,
            more,
        } => {
            assert_eq!(param, "p1");
            assert_eq!(word, "customer");
            assert_eq!(w, written);
            assert!((1..=3).contains(&suggestions.len()));
            let names = suggestions.iter().map(|c| c.display.clone()).collect();
            let more = *more;
            (d, names, more)
        }
        other => panic!("{written}: expected DidYouMean, got {other:?}"),
    }
}

#[test]
fn nickname_suggests_formal() {
    let f = nicks();
    let (d, names, more) = offered(&f, "Bob Ravn");
    assert_eq!(names, vec!["Robert Ravn"]);
    assert!(!more);
    // A pick past the list is a caller error.
    assert!(answer(d.clone(), Answer::DidYouMean(2), &f.lex).is_err());
    let d = ready(answer(d, Answer::DidYouMean(1), &f.lex).unwrap());
    assert_eq!(d.text, "How much does :p1 owe?");
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![1])));
    assert_eq!(d.params[0].display, "Robert Ravn, Aarhus (customer #1)");
}

#[test]
fn formal_suggests_nickname() {
    let f = nicks();
    let (d, names, _) = offered(&f, "Robert Juhl");
    assert_eq!(names, vec!["Bob Juhl"]);
    let d = ready(answer(d, Answer::DidYouMean(1), &f.lex).unwrap());
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![2])));
}

#[test]
fn danish_nicknames() {
    let f = nicks();
    for (written, formal, key) in [
        ("Lasse Højer", "Lars Højer", 3),
        ("Trine Lindqvist", "Katrine Lindqvist", 4),
        ("Grethe Øhlenschlæger", "Margrethe Øhlenschlæger", 5),
    ] {
        let q = format!("Hvad skylder {written}?");
        let d = ask(run(&f, &q, &person(written)));
        assert_eq!(d.lang, Lang::Da);
        let names: Vec<&str> = match &d.pending[0] {
            Pending::DidYouMean {
                word, suggestions, ..
            } => {
                assert_eq!(word, "kunde");
                suggestions.iter().map(|c| c.display.as_str()).collect()
            }
            other => panic!("{written}: {other:?}"),
        };
        assert_eq!(names, vec![formal], "{written}");
        let d = ready(answer(d, Answer::DidYouMean(1), &f.lex).unwrap());
        assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![key])), "{written}");
        assert_eq!(d.text, "Hvad skylder :p1?");
    }
}

#[test]
fn nickname_needs_exact_surname() {
    let f = nicks();
    // `bob ravvn` → `robert ravvn` is no name, and `robert ravn` is more
    // than 2 edits away: nothing is suggested, the name waits for the touch.
    let d = ask(run(
        &f,
        "How much does Bob Ravvn owe?",
        &person("Bob Ravvn"),
    ));
    assert!(d.params.is_empty());
    match &d.pending[0] {
        Pending::KeepName { name, .. } => assert_eq!(name, "Bob Ravvn"),
        other => panic!("expected KeepName, got {other:?}"),
    }
    assert_eq!(d.pending.len(), 1);
}

#[test]
fn three_suggestions_pick_second() {
    let f = nicks();
    let (d, names, more) = offered(&f, "Sara Lind");
    assert_eq!(names, vec!["Sara Linde", "Sara Lindh", "Sara Lindt"]);
    assert!(!more);
    let d = ready(answer(d, Answer::DidYouMean(2), &f.lex).unwrap());
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![7])));
    assert_eq!(d.params[0].display, "Sara Lindh, Odense (customer #7)");
    // A fourth name as close is not listed, and says so.
    let mut four = NICKS.to_vec();
    four.push(("Sara", "Linds", "Vejle"));
    let f = fx_with(&four);
    let (_, names, more) = offered(&f, "Sara Lind");
    assert_eq!(names.len(), 3);
    assert!(more);
}

#[test]
fn suggestion_then_namesakes() {
    let f = nicks();
    let (d, names, _) = offered(&f, "Tom Krog");
    assert_eq!(names, vec!["Thomas Krog"]);
    let d = ask(answer(d, Answer::DidYouMean(1), &f.lex).unwrap());
    match &d.pending[0] {
        Pending::Pick { candidates, .. } => {
            let keys: Vec<i64> = candidates.iter().map(|c| c.key).collect();
            assert_eq!(keys, vec![9, 10]);
        }
        other => panic!("expected Pick, got {other:?}"),
    }
    assert_eq!(d.params[0].bound, None);
    let d = ready(answer(d, Answer::Pick(2), &f.lex).unwrap());
    assert_eq!(d.params[0].bound, Some(Bound::Keys(vec![10])));
}

#[test]
fn suggestion_never_binds_without_a_pick() {
    let f = nicks();
    let (d, _, _) = offered(&f, "Bob Ravn");
    let k = ask(answer(d, Answer::DidYouMean(0), &f.lex).unwrap());
    assert!(k.params.is_empty());
    assert_eq!(k.text, "How much does Bob Ravn owe?");
    match &k.pending[0] {
        Pending::KeepName { name, .. } => assert_eq!(name, "Bob Ravn"),
        other => panic!("expected KeepName, got {other:?}"),
    }
    match refusal(answer(k, Answer::KeepName(false), &f.lex).unwrap()) {
        Refusal::NameRefused { name } => assert_eq!(name, "Bob Ravn"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn table_is_normalized_and_symmetric() {
    use saiife_shield::nicknames::{counterparts, pairs};
    use saiife_shield::norm::normalize;
    let pairs = pairs().expect("every line parses");
    assert!(pairs.len() >= 50);
    let mut names: Vec<&str> = Vec::new();
    for (a, b) in &pairs {
        for x in [*a, *b] {
            assert_eq!(normalize(x), x, "not normalized: {x}");
            assert!(!x.contains(' '), "one token: {x}");
            names.push(x);
        }
        assert!(counterparts(a).contains(b), "{a} -> {b}");
        assert!(counterparts(b).contains(a), "{b} -> {a}");
    }
    names.sort_unstable();
    names.dedup();
    for a in &names {
        for b in counterparts(a) {
            assert!(counterparts(b).contains(a), "{a} <-> {b}");
        }
    }
    // The pairs the plan names, a few of each language.
    for (a, b) in [
        ("bob", "robert"),
        ("robert", "robbie"),
        ("lasse", "lars"),
        ("soes", "susanne"),
        ("grethe", "margrethe"),
        ("nick", "nikolaj"),
        ("kim", "kimberly"),
    ] {
        assert!(counterparts(a).contains(&b), "{a} -> {b}");
    }
    assert!(counterparts("zzz").is_empty());
}

// ------------------------------------------- plan 49 T7: row counts (R49-4) ----

use saiife_shield::question::NOT_ROW_COUNT;
use saiife_shield::schema::ParamRole;

fn run_lang(f: &Fx, q: &str, lang: Lang) -> Step {
    parameterize(q, Some(lang), &f.schema, &f.lex, &none()).unwrap()
}

/// `q` binds exactly one parameter, a RowCount Integer `n`, and reads `text`.
fn row_count(s: Step, q: &str, text: &str, n: i64) {
    let d = ready(s);
    assert_eq!(d.text, text, "{q}");
    let rc: Vec<_> = d
        .params
        .iter()
        .filter(|p| p.role == Some(ParamRole::RowCount))
        .collect();
    assert_eq!(rc.len(), 1, "{q}");
    assert_eq!(rc[0].ty, ParamType::Integer, "{q}");
    assert_eq!(rc[0].bound, Some(Bound::Integer(n)), "{q}");
    assert_eq!(rc[0].display, n.to_string(), "{q}");
}

#[test]
fn row_count_phrases_bind() {
    let f = fx();
    // The ordinal is inside the bound span: the firewall reads a bare
    // `first` in draft text as a number word (T4 round 3).
    row_count(
        run(&f, "Show the first 10 customers by segment", &none()),
        "first",
        "Show the :p1 customers by segment",
        10,
    );
    let en: [(&str, &str, i64); 6] = [
        (
            "Show the top 5 cities by revenue",
            "Show the top :p1 cities by revenue",
            5,
        ),
        (
            "Which are the 3 largest segments?",
            "Which are the :p1 largest segments?",
            3,
        ),
        (
            "Show the bottom ten cities by revenue",
            "Show the bottom :p1 cities by revenue",
            10,
        ),
        (
            "List the last 4 customers by city",
            "List the last :p1 customers by city",
            4,
        ),
        (
            "Show the 2 worst cities by revenue",
            "Show the :p1 worst cities by revenue",
            2,
        ),
        (
            "Show top 7 segments by revenue",
            "Show top :p1 segments by revenue",
            7,
        ),
    ];
    for (q, t, n) in en {
        row_count(run_lang(&f, q, Lang::En), q, t, n);
    }
    let da: [(&str, &str, i64); 5] = [
        (
            "Vis de 10 første kunder efter segment",
            "Vis de :p1 kunder efter segment",
            10,
        ),
        (
            "Hvilke er de tre største byer?",
            "Hvilke er de :p1 største byer?",
            3,
        ),
        (
            "Vis de første 6 kunder efter segment",
            "Vis de :p1 kunder efter segment",
            6,
        ),
        ("Vis de 4 bedste byer", "Vis de :p1 bedste byer", 4),
        (
            "Vis top 5 byer efter omsætning",
            "Vis top :p1 byer efter omsætning",
            5,
        ),
    ];
    for (q, t, n) in da {
        row_count(run_lang(&f, q, Lang::Da), q, t, n);
    }
    // A row count and a year: one RowCount and the DateRange.
    let d = ready(run(&f, "Show the top 5 cities by revenue in 2025", &none()));
    assert_eq!(d.text, "Show the top :p1 cities by revenue in :p2");
    assert_eq!(d.params[0].role, Some(ParamRole::RowCount));
    assert_eq!(d.params[1].ty, ParamType::DateRange);
    assert_eq!(d.params[1].role, None);
    // Any other number beside the phrase still refuses.
    for q in [
        "Show the first 10 2025 customers by segment",
        "Show the top 5 10 cities",
        "Show the second 10 customers",
    ] {
        assert_eq!(
            bad_literal_why(run_lang(&f, q, Lang::En)),
            SIDE_BY_SIDE,
            "{q}"
        );
    }
    // A period is not a row count.
    let d = ready(run(
        &f,
        "What was the revenue in the first quarter of 2025?",
        &none(),
    ));
    assert_eq!(d.params.len(), 1);
    assert_eq!(d.params[0].ty, ParamType::DateRange);
    assert_eq!(d.params[0].role, None);
    // A time unit after N: an Integer as before, no row-count role.
    for (q, lang) in [
        ("What did we invoice in the last 3 months?", Lang::En),
        ("Hvad fakturerede vi de sidste 3 måneder?", Lang::Da),
        ("Show the top 3 months by revenue", Lang::En),
        ("Vis de 3 sidste måneder", Lang::Da),
    ] {
        let d = ready(run_lang(&f, q, lang));
        assert_eq!(d.params.len(), 1, "{q}");
        assert_eq!(d.params[0].ty, ParamType::Integer, "{q}");
        assert_eq!(d.params[0].bound, Some(Bound::Integer(3)), "{q}");
        assert_eq!(d.params[0].role, None, "{q}");
    }
    // The closed shape list: a compound word after N is not a form.
    let d = ready(run_lang(
        &f,
        "What are the 3 best-selling cities?",
        Lang::En,
    ));
    assert_eq!(d.params[0].role, None);
    // A plain integer elsewhere has no role.
    let d = ready(run(
        &f,
        "Which customers have more than 3 invoices?",
        &none(),
    ));
    assert_eq!(d.params[0].role, None);
}

#[test]
fn row_count_out_of_range_refuses() {
    let f = fx();
    for q in [
        "Show the top 0 cities by revenue",
        "Show the top 1000001 cities by revenue",
        "Vis de 0 største byer",
    ] {
        let lang = if q.starts_with("Vis") {
            Lang::Da
        } else {
            Lang::En
        };
        assert_eq!(bad_literal_why(run_lang(&f, q, lang)), NOT_ROW_COUNT, "{q}");
    }
    // The largest row count binds.
    row_count(
        run_lang(&f, "Show the top 1000000 cities", Lang::En),
        "max",
        "Show the top :p1 cities",
        1_000_000,
    );
}

// ------------------------- plan 49 T5: number locale and reading prompts ----

use saiife_shield::lang::{NumberLocale, AMBIGUOUS_NUMBER};
use saiife_shield::question::{ROW_ORDER_MISSING, SCALE_ONE_READING};

fn run_opts(f: &Fx, q: &str, lang: Option<Lang>, locale: Option<NumberLocale>) -> Step {
    let o = ParamOptions {
        lang,
        today: "2026-11-18".into(),
        number_locale: locale,
        row_order_prompt: false,
    };
    parameterize_with(q, &o, &f.schema, &f.lex, &none()).unwrap()
}

fn amount_of(d: &Draft, i: usize) -> Decimal {
    match &d.params[i].bound {
        Some(Bound::Amount(v)) => *v,
        other => panic!("p{}: {other:?}", i + 1),
    }
}

/// The NumberReading step of a draft: (param, written, readings).
fn number_reading(d: &Draft) -> (String, String, [Decimal; 2]) {
    match &d.pending[0] {
        Pending::NumberReading {
            param,
            written,
            readings,
        } => (param.clone(), written.clone(), *readings),
        other => panic!("expected NumberReading, got {other:?}"),
    }
}

/// The ScaleReading step of a draft: (params, written, readings).
fn scale_reading(d: &Draft) -> ([String; 2], String, [[Decimal; 2]; 2]) {
    match &d.pending[0] {
        Pending::ScaleReading {
            params,
            written,
            readings,
        } => (params.clone(), written.clone(), *readings),
        other => panic!("expected ScaleReading, got {other:?}"),
    }
}

#[test]
fn locale_reads_grouping_in_questions() {
    let f = fx();
    use NumberLocale::{Da, En};
    for (q, loc, v) in [
        ("Which customers owe over 10.000?", Da, "10000"),
        ("Which customers owe over 1.500 kr.?", Da, "1500"),
        ("Which customers owe over 10,000?", En, "10000"),
        ("Which customers owe over 1.500?", En, "1.5"),
    ] {
        let d = ready(run_opts(&f, q, None, Some(loc)));
        assert_eq!(amount_of(&d, 0), dec(v), "{q}");
    }
}

#[test]
fn no_locale_prompts() {
    let f = fx();
    let q = "Which customers owe over 10.000?";
    let d = ask(run_opts(&f, q, None, None));
    let (param, written, readings) = number_reading(&d);
    assert_eq!(param, "p1");
    assert_eq!(written, "10.000");
    assert_eq!(readings, [dec("10000"), dec("10")]);
    assert_eq!(d.text, "Which customers owe over :p1?");
    assert_eq!(d.params[0].ty, ParamType::Amount);
    assert_eq!(d.params[0].bound, None);
    // Nothing about the readings shows in Debug.
    let dbg = format!("{d:?}");
    assert!(!dbg.contains("10000") && !dbg.contains("10.000"), "{dbg}");
    let r = ready(answer(d, Answer::NumberReading(1), &f.lex).unwrap());
    assert_eq!(amount_of(&r, 0), dec("10000"));
    // A percent keeps its type.
    let d = ask(run_opts(&f, "Who has over 1,500 percent?", None, None));
    assert_eq!(d.params[0].ty, ParamType::Percent);
    let r = ready(answer(d, Answer::NumberReading(2), &f.lex).unwrap());
    assert_eq!(r.params[0].bound, Some(Bound::Percent(dec("1.5"))));
    // A scaled number: the readings are scaled too.
    let d = ask(run_opts(&f, "Who owes over 1.500 thousand?", None, None));
    let (_, written, readings) = number_reading(&d);
    assert_eq!(written, "1.500 thousand");
    assert_eq!(readings, [dec("1500000"), dec("1500")]);
}

#[test]
fn unambiguous_beats_locale_in_questions() {
    let f = fx();
    let d = ready(run_opts(
        &f,
        "Which customers owe over 10.000,50?",
        None,
        Some(NumberLocale::En),
    ));
    assert_eq!(amount_of(&d, 0), dec("10000.50"));
    let d = ready(run_opts(
        &f,
        "Which customers owe over 12,345.67?",
        None,
        Some(NumberLocale::Da),
    ));
    assert_eq!(amount_of(&d, 0), dec("12345.67"));
    // And with no locale at all: no prompt.
    let d = ready(run_opts(
        &f,
        "Which customers owe over 12,345.67?",
        None,
        None,
    ));
    assert_eq!(amount_of(&d, 0), dec("12345.67"));
}

#[test]
fn explicit_lang_still_decides() {
    let f = fx();
    let q = "Which customers owe over 10.000?";
    let d = ready(run_opts(&f, q, Some(Lang::Da), None));
    assert_eq!(amount_of(&d, 0), dec("10000"));
    // An explicit language beats the locale (R49-5 precedence).
    let d = ready(run_opts(&f, q, Some(Lang::Da), Some(NumberLocale::En)));
    assert_eq!(amount_of(&d, 0), dec("10000"));
    let d = ready(run_opts(&f, q, Some(Lang::En), Some(NumberLocale::Da)));
    assert_eq!(amount_of(&d, 0), dec("10"));
}

#[test]
fn reading_zero_refuses() {
    let f = fx();
    let q = "Which customers owe over 10.000?";
    let d = ask(run_opts(&f, q, None, None));
    match refusal(answer(d.clone(), Answer::NumberReading(0), &f.lex).unwrap()) {
        Refusal::BadLiteral { span, why } => {
            assert_eq!(why, AMBIGUOUS_NUMBER);
            assert_eq!(&q[span.0..span.1], "10.000");
        }
        other => panic!("{other:?}"),
    }
    // Past the list, or the wrong kind of answer, is an error.
    assert!(answer(d.clone(), Answer::NumberReading(3), &f.lex).is_err());
    assert!(answer(d, Answer::ScaleReading(1), &f.lex).is_err());
}

#[test]
fn display_shows_reading() {
    use saiife_shield::preview::preview;
    use saiife_shield::sql::validate;
    let f = fx();
    let d = ask(run_opts(&f, "Which customers owe over 10.000?", None, None));
    let two = ready(answer(d.clone(), Answer::NumberReading(2), &f.lex).unwrap());
    assert_eq!(two.params[0].display, "10");
    let one = ready(answer(d, Answer::NumberReading(1), &f.lex).unwrap());
    assert_eq!(one.params[0].display, "10,000");
    let d = ask(run_opts(
        &f,
        "Hvilke kunder skylder over 1.500 kr.?",
        None,
        None,
    ));
    let da = ready(answer(d.clone(), Answer::NumberReading(1), &f.lex).unwrap());
    assert_eq!(da.params[0].display, "1 500 kr.");
    let da2 = ready(answer(d, Answer::NumberReading(2), &f.lex).unwrap());
    assert_eq!(da2.params[0].display, "1,5 kr.");
    // A locale decides the display the same way.
    let d = ready(run_opts(
        &f,
        "Which customers owe over 10.000?",
        None,
        Some(NumberLocale::Da),
    ));
    assert_eq!(d.params[0].display, "10,000");
    // The preview prints the value as read, not as written.
    let schema = Schema {
        dataset: "crm".parse().unwrap(),
        tables: vec![TableInfo {
            name: "invoices".into(),
            alias: None,
            rows: 5000,
            columns: vec![
                ColumnInfo {
                    name: "id".into(),
                    ty: ColType::Integer,
                    class: ColumnClass::Identifier,
                    alias: None,
                },
                ColumnInfo {
                    name: "total".into(),
                    ty: ColType::Real,
                    class: ColumnClass::Sensitive,
                    alias: None,
                },
            ],
        }],
        entities: vec![],
        joins: vec![],
        row_keys: vec![],
    };
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE i.total > :p1";
    let v = validate(sql, &schema, &[], &two.params).unwrap();
    let p = preview(&v, &two.params, &schema, Lang::En);
    assert!(p.text.contains("10"), "{}", p.text);
    assert!(!p.text.contains("10.000"), "{}", p.text);
}

#[test]
fn two_ambiguous_one_remember() {
    let f = fx();
    // The same separator: the first answer decides the second.
    let d = ask(run_opts(
        &f,
        "Which customers owe between 1.500 and 10.000?",
        None,
        None,
    ));
    assert_eq!(d.pending.len(), 2);
    let (param, _, readings) = number_reading(&d);
    assert_eq!(param, "p1");
    assert_eq!(readings, [dec("1500"), dec("1.5")]);
    let r = ready(answer(d, Answer::NumberReading(1), &f.lex).unwrap());
    assert_eq!(amount_of(&r, 0), dec("1500"));
    assert_eq!(amount_of(&r, 1), dec("10000"));
    assert_eq!(r.params[1].display, "10,000");
    // The decimal reading carries over the same way.
    let d = ask(run_opts(
        &f,
        "Which customers owe between 1.500 and 10.000?",
        None,
        None,
    ));
    let r = ready(answer(d, Answer::NumberReading(2), &f.lex).unwrap());
    assert_eq!(amount_of(&r, 1), dec("10"));
    // Another separator gets its own prompt (R12).
    let d = ask(run_opts(
        &f,
        "Which customers owe between 1.500 and 10,000?",
        None,
        None,
    ));
    let d = ask(answer(d, Answer::NumberReading(1), &f.lex).unwrap());
    let (param, written, _) = number_reading(&d);
    assert_eq!((param.as_str(), written.as_str()), ("p2", "10,000"));
    let r = ready(answer(d, Answer::NumberReading(2), &f.lex).unwrap());
    assert_eq!(amount_of(&r, 0), dec("1500"));
    assert_eq!(amount_of(&r, 1), dec("10"));
}

#[test]
fn scale_reading_prompts() {
    let f = fx();
    let d = ask(run(
        &f,
        "Which customers owe between 1 and 2 million?",
        &none(),
    ));
    let (params, written, readings) = scale_reading(&d);
    assert_eq!(params, ["p1".to_string(), "p2".to_string()]);
    assert_eq!(written, "1 and 2 million");
    assert_eq!(
        readings,
        [[dec("1000000"), dec("2000000")], [dec("1"), dec("2000000")]]
    );
    assert_eq!(d.text, "Which customers owe between :p1 and :p2?");
    assert!(d.params.iter().all(|p| p.ty == ParamType::Amount));
    let dbg = format!("{d:?}");
    assert!(
        !dbg.contains("2000000") && !dbg.contains("million"),
        "{dbg}"
    );
    let r = ready(answer(d.clone(), Answer::ScaleReading(1), &f.lex).unwrap());
    assert_eq!(amount_of(&r, 0), dec("1000000"));
    assert_eq!(amount_of(&r, 1), dec("2000000"));
    assert_eq!(r.params[0].display, "1,000,000");
    assert_eq!(r.params[1].display, "2,000,000");
    match refusal(answer(d, Answer::ScaleReading(0), &f.lex).unwrap()) {
        Refusal::BadLiteral { span, why } => {
            assert_eq!(why, ONE_SCALE_TWO_NUMBERS);
            let q = "Which customers owe between 1 and 2 million?";
            assert_eq!(&q[span.0..span.1], "1 and 2 million");
        }
        other => panic!("{other:?}"),
    }
    // Owner decision 1 (2026-12-02): an upside-down reading is dropped; a
    // single reading left is never bound silently. It refuses, with its
    // span, until the T9 confirmation prompt exists.
    for (q, range) in [
        (
            "Which customers owe from 500 to 2 million?",
            "500 to 2 million",
        ),
        (
            "Which customers owe between 2 and 1 million?",
            "2 and 1 million",
        ),
        (
            "Hvilke kunder skylder mellem 2 og 1 million kr.?",
            "2 og 1 million kr.",
        ),
    ] {
        match refusal(run(&f, q, &none())) {
            Refusal::BadLiteral { span, why } => {
                assert_eq!(why, SCALE_ONE_READING, "{q}");
                assert_eq!(&q[span.0..span.1], range, "{q}");
            }
            other => panic!("{q}: {other:?}"),
        }
    }
    let d = ask(run(
        &f,
        "Hvilke kunder skylder mellem 1 og 2 millioner kr.?",
        &none(),
    ));
    let (_, written, readings) = scale_reading(&d);
    assert_eq!(written, "1 og 2 millioner kr.");
    assert_eq!(readings[0], [dec("1000000"), dec("2000000")]);
    let r = ready(answer(d, Answer::ScaleReading(1), &f.lex).unwrap());
    assert_eq!(amount_of(&r, 0), dec("1000000"));
    assert_eq!(r.params[0].display, "1 000 000");
    let d = ask(run(&f, "Which customers owe 1,5 to 2 thousand?", &none()));
    let (_, _, readings) = scale_reading(&d);
    assert_eq!(readings[0], [dec("1500"), dec("2000")]);
    for q in [
        "Which customers owe between 10 and 20 percent?",
        "What was the revenue in the 1st and 2nd quarter 2025?",
    ] {
        assert_eq!(
            bad_literal_why(run(&f, q, &none())),
            ONE_SCALE_TWO_NUMBERS,
            "{q}"
        );
    }
}

#[test]
fn param_spans_point_into_the_question() {
    let f = fx();
    let q = "What does Søren Ærø owe over 10 000 kr.?";
    let d = ready(run(&f, q, &none()));
    assert_eq!(d.param_spans.len(), 2);
    for (name, a, b) in &d.param_spans {
        let p = d.params.iter().find(|p| &p.name == name).unwrap();
        match p.ty {
            ParamType::Amount => assert_eq!(&q[*a..*b], "10 000 kr."),
            _ => assert_eq!(&q[*a..*b], "Søren Ærø"),
        }
    }
}

// ------------------------- owner ruling O-2: first/last N needs an order ----

#[test]
fn first_or_last_n_needs_an_order() {
    let f = fx();
    for (q, lang) in [
        ("Show the first 10 customers", Lang::En),
        ("Show the last 5 customers", Lang::En),
        ("Show the first 10 customers. Sort by city", Lang::En),
        ("Show the first 10 customers by", Lang::En),
        ("Vis de første 10 kunder", Lang::Da),
        ("Vis de 10 første kunder", Lang::Da),
        ("Vis de 5 sidste kunder", Lang::Da),
        ("Vis de 5 sidste kunder? efter segment", Lang::Da),
    ] {
        assert_eq!(
            bad_literal_why(run_lang(&f, q, lang)),
            ROW_ORDER_MISSING,
            "{q}"
        );
    }
    for (q, lang, text) in [
        (
            "Show the first 10 customers by segment",
            Lang::En,
            "Show the :p1 customers by segment",
        ),
        (
            "Show the last 5 customers by city",
            Lang::En,
            "Show the last :p1 customers by city",
        ),
        (
            "Show the first 3 customers by Last Name.",
            Lang::En,
            "Show the :p1 customers by Last Name.",
        ),
        (
            "Show the first 3 customers by last_name, please",
            Lang::En,
            "Show the :p1 customers by last_name, please",
        ),
        (
            "Vis de første 10 kunder efter segment",
            Lang::Da,
            "Vis de :p1 kunder efter segment",
        ),
        (
            "Vis de 5 sidste kunder efter city",
            Lang::Da,
            "Vis de :p1 sidste kunder efter city",
        ),
        // Owner decision 4: a period unit word counts (plan 49 T9a: a
        // period value such as `januar` does not).
        (
            "Vis de 5 første kunder efter måned",
            Lang::Da,
            "Vis de :p1 kunder efter måned",
        ),
        (
            "Show the first 5 customers by month",
            Lang::En,
            "Show the :p1 customers by month",
        ),
    ] {
        let d = ready(run_lang(&f, q, lang));
        assert_eq!(d.text, text, "{q}");
        assert_eq!(d.params[0].role, Some(ParamRole::RowCount), "{q}");
    }
    // Owner decision 4 (2026-12-02): the word after by/efter must be a
    // column name the cloud sees (an aliased column by its alias), or a
    // period word. Anything else
    // is no order a method could apply: refuse, never guess.
    for (q, lang) in [
        ("Show the first 10 customers by revenue", Lang::En),
        ("Show the first 10 customers by Anna", Lang::En),
        ("Show the last 5 customers by name", Lang::En),
        ("Show the last 5 customers by the city", Lang::En),
        ("Vis de 10 første kunder efter omsætning", Lang::Da),
        ("Vis de første 10 kunder efter Anna", Lang::Da),
        ("Vis de 5 sidste kunder efter kreditgrænse", Lang::Da),
    ] {
        assert_eq!(
            bad_literal_why(run_lang(&f, q, lang)),
            ROW_ORDER_MISSING,
            "{q}"
        );
    }
    // An alias counts like the column name.
    let mut aliased = f.schema.clone();
    aliased.tables[0].columns[4].alias = Some("omsætning".into());
    for (q, lang) in [
        ("Vis de 10 første kunder efter omsætning", Lang::Da),
        ("Show the first 10 customers by Omsætning", Lang::En),
    ] {
        let d = ready(parameterize(q, Some(lang), &aliased, &f.lex, &none()).unwrap());
        assert_eq!(d.params[0].role, Some(ParamRole::RowCount), "{q}");
    }
    // Owner decision 2026-12-03 (review M5): only names the cloud schema
    // shows count. An aliased column's own name is hidden from the cloud
    // (it sees the alias), so ordering by it refuses.
    aliased.tables[0].columns[2].alias = Some("surname".into());
    for (q, lang) in [
        ("Vis de 10 første kunder efter segment", Lang::Da),
        ("Show the first 10 customers by segment", Lang::En),
        ("Show the first 3 customers by last name", Lang::En),
        ("Show the first 3 customers by last_name", Lang::En),
    ] {
        let step = parameterize(q, Some(lang), &aliased, &f.lex, &none()).unwrap();
        assert_eq!(bad_literal_why(step), ROW_ORDER_MISSING, "{q}");
    }
    let q = "Show the first 3 customers by surname";
    let d = ready(parameterize(q, Some(Lang::En), &aliased, &f.lex, &none()).unwrap());
    assert_eq!(d.params[0].role, Some(ParamRole::RowCount), "{q}");
    // top/bottom and `the N largest` need no order word.
    for (q, lang) in [
        ("Show the top 5 cities", Lang::En),
        ("Show the bottom 5 cities", Lang::En),
        ("Which are the 3 largest segments?", Lang::En),
        ("Vis de 4 bedste byer", Lang::Da),
        ("Vis de 3 største byer", Lang::Da),
    ] {
        let d = ready(run_lang(&f, q, lang));
        assert_eq!(d.params[0].role, Some(ParamRole::RowCount), "{q}");
    }
}

/// Final review (p49 T5): no reading left (both upside down) refuses, and
/// asks nothing.
#[test]
fn scale_reading_upside_down_refuses() {
    let f = fx();
    let q = "Which customers owe from 5000000 to 2 million?";
    match refusal(run(&f, q, &none())) {
        Refusal::BadLiteral { span, why } => {
            assert_eq!(why, ONE_SCALE_TWO_NUMBERS);
            assert_eq!(&q[span.0..span.1], "5000000 to 2 million");
        }
        other => panic!("{other:?}"),
    }
}

/// Final review (p49 T5): a name claimed in the gap of a scale range is a
/// refusal with its span, never an internal `Corrupt` error.
#[test]
fn scale_range_split_by_a_name_refuses() {
    let f = fx();
    let q = "Which customers owe between 1 and 2 million?";
    let det = ListDetector::new(&[("and", SpanLabel::Person)]);
    match refusal(parameterize(q, None, &f.schema, &f.lex, &det).unwrap()) {
        Refusal::BadLiteral { span, why } => {
            assert_eq!(why, ONE_SCALE_TWO_NUMBERS);
            assert_eq!(&q[span.0..span.1], "1 and");
        }
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------- plan 49 T6 (R49-2) ----

use saiife_shield::question::{find_quotes, PHRASE_TOO_LONG, QUOTE_NOT_CLOSED};

/// The `fx_with` customers plus a public `status` (`paid`, `open`) and a
/// free-text `notes` column (synthetic Danish notes with æ ø å).
fn fx_notes() -> Fx {
    let people: Vec<(&str, &str, &str)> = PEOPLE.to_vec();
    let notes = [
        "rykker sendt",
        "betalt med kort på Ærø",
        "levering til Aarhus",
        "kunden ringede om fakturaen",
        "afhentes i butikken",
    ];
    let rows: Vec<Vec<Cell>> = people
        .iter()
        .enumerate()
        .map(|(i, (f, l, c))| {
            vec![
                Cell::Int(i as i64 + 1),
                Cell::Text((*f).into()),
                Cell::Text((*l).into()),
                Cell::Text((*c).into()),
                Cell::Text("retail".into()),
                Cell::Text(if i % 2 == 0 { "paid" } else { "open" }.into()),
                Cell::Text(notes[i % notes.len()].into()),
            ]
        })
        .collect();
    let mut schema = schema(rows.len() as u64);
    for (n, class) in [
        ("status", ColumnClass::Public),
        ("notes", ColumnClass::FreeText),
    ] {
        schema.tables[0].columns.push(ColumnInfo {
            name: n.into(),
            ty: ColType::Text,
            class,
            alias: None,
        });
    }
    let mut src = VecSource {
        tables: vec![(
            SourceTable {
                name: "customers".into(),
                columns: schema.tables[0]
                    .columns
                    .iter()
                    .map(|c| c.name.clone())
                    .collect(),
            },
            rows,
        )],
    };
    let dir = tempfile::tempdir().unwrap();
    let ds = dir.path().join("ds");
    let info = build_snapshot(&mut src, &ds, &mut |_| {}).unwrap();
    let lexp = ds.join("lexicon.sqlite");
    build_lexicon(&info.path, &schema, &lexp).unwrap();
    Fx {
        _dir: dir,
        lex: Lexicon::open(&lexp).unwrap(),
        schema,
    }
}

fn phrases(d: &Draft) -> Vec<String> {
    d.params
        .iter()
        .filter_map(|p| match (&p.ty, &p.bound) {
            (ParamType::Phrase, Some(Bound::Phrase(s))) => Some(s.clone()),
            (ParamType::Phrase, other) => panic!("a phrase bound as {other:?}"),
            _ => None,
        })
        .collect()
}

#[test]
fn quoted_phrase_becomes_param() {
    let f = fx_notes();
    let d = ready(run(
        &f,
        "Hvor mange fakturaer har noten 'rykker sendt'?",
        &none(),
    ));
    assert_eq!(d.text, "Hvor mange fakturaer har noten :p1?");
    assert_eq!(d.params.len(), 1);
    assert_eq!(d.params[0].name, "p1");
    assert_eq!(d.params[0].ty, ParamType::Phrase);
    assert_eq!(d.params[0].ty.tag(), "phrase");
    assert_eq!(
        d.params[0].bound,
        Some(Bound::Phrase("rykker sendt".into()))
    );
    assert_eq!(d.params[0].display, "rykker sendt");
    // The span covers the quotes.
    let q = "Hvor mange fakturaer har noten 'rykker sendt'?";
    assert_eq!(d.param_spans, vec![("p1".to_string(), 31, 45)]);
    assert_eq!(&q[31..45], "'rykker sendt'");
    // Inner whitespace collapsed, trimmed.
    let d = ready(run(
        &f,
        "How many notes say \"  reminder \t  sent \"?",
        &none(),
    ));
    assert_eq!(phrases(&d), vec!["reminder sent".to_string()]);
    assert_eq!(d.text, "How many notes say :p1?");
    // The template key tells a phrase question apart.
    let (_, tags) = template_key(&d);
    assert_eq!(tags, vec!["phrase".to_string()]);
}

#[test]
fn quotes_win_over_spans() {
    let f = fx_notes();
    // `paid` is a public status value; `Aarhus` a known city; `Anna Berg`
    // two customers; `100%` and `2025` literals: inside quotes, nothing is
    // parsed further.
    for (q, want) in [
        ("How many invoices say 'paid by card'?", "paid by card"),
        (
            "Hvor mange fakturaer har noten 'levering til Aarhus'?",
            "levering til Aarhus",
        ),
        ("How many notes say 'Anna Berg'?", "Anna Berg"),
        ("How many notes say '100% betalt 2025'?", "100% betalt 2025"),
    ] {
        let d = ready(run(&f, q, &none()));
        assert_eq!(d.params.len(), 1, "{q}");
        assert_eq!(phrases(&d), vec![want.to_string()], "{q}");
        assert!(d.pending.is_empty(), "{q}");
    }
    // A span outside the quotes still binds as before.
    let d = ready(run(
        &f,
        "How many paid invoices say 'reminder sent'?",
        &none(),
    ));
    assert_eq!(d.params.len(), 2);
    assert!(matches!(d.params[0].ty, ParamType::Text { .. }));
    assert_eq!(phrases(&d), vec!["reminder sent".to_string()]);
    // A detector span inside the quotes is dropped.
    let det = ListDetector::new(&[("Freja Holm", SpanLabel::Person)]);
    let d = ready(run(&f, "How many notes say 'ring til Freja Holm'?", &det));
    assert_eq!(phrases(&d), vec!["ring til Freja Holm".to_string()]);
    assert!(d.pending.is_empty());
}

#[test]
fn apostrophe_is_not_a_quote() {
    let f = fx_notes();
    for q in [
        "How many of Søren's notes are there?",
        "How many customers' notes are there?",
        "What was 2025's total?",
    ] {
        let s = run(&f, q, &none());
        let d = match s {
            Step::Ready(d) | Step::Ask(d) => d,
            Step::Refuse(r) => panic!("{q}: refused {r:?}"),
        };
        assert!(phrases(&d).is_empty(), "{q}");
        assert!(d.text.contains('\''), "{q}: {}", d.text);
    }
    // An apostrophe inside a phrase: the closing quote must precede a
    // non-letter.
    let d = ready(run(
        &f,
        "How many customers' notes say 'Søren's bil'?",
        &none(),
    ));
    assert_eq!(phrases(&d), vec!["Søren's bil".to_string()]);
    assert_eq!(d.text, "How many customers' notes say :p1?");
}

#[test]
fn no_free_text_column_no_phrase() {
    let f = fx();
    let q = "Hvor mange fakturaer har noten 'rykker sendt'?";
    let d = ready(run(&f, q, &none()));
    assert!(d.params.is_empty());
    assert_eq!(d.text, q);
    // find_quotes itself still finds it; the parameterizer only uses it
    // when the dataset has a free-text column.
    assert_eq!(find_quotes(q).unwrap().len(), 1);
}

#[test]
fn typographic_quotes() {
    let f = fx_notes();
    for q in [
        "Hvor mange noter siger “rykker sendt”?",
        "Hvor mange noter siger „rykker sendt“?",
        "Hvor mange noter siger «rykker sendt»?",
        "Hvor mange noter siger ‘rykker sendt’?",
        "Hvor mange noter siger \"rykker sendt\"?",
    ] {
        let d = ready(run(&f, q, &none()));
        assert_eq!(phrases(&d), vec!["rykker sendt".to_string()], "{q}");
        assert_eq!(d.text, "Hvor mange noter siger :p1?", "{q}");
    }
    let spans = find_quotes("a 'x' and “y z” and «æ ø å»").unwrap();
    let got: Vec<(usize, usize, &str)> = spans
        .iter()
        .map(|s| (s.start, s.end, s.phrase.as_str()))
        .collect();
    assert_eq!(got, vec![(2, 5, "x"), (10, 19, "y z"), (24, 36, "æ ø å")]);
}

#[test]
fn phrase_too_long() {
    let f = fx_notes();
    let long = "a".repeat(201);
    let q = format!("How many notes say '{long}'?");
    match refusal(run(&f, &q, &none())) {
        Refusal::BadLiteral { span, why } => {
            assert_eq!(why, PHRASE_TOO_LONG);
            assert_eq!(why, "phrase too long");
            assert_eq!(&q[span.0..span.1], format!("'{long}'"));
        }
        other => panic!("{other:?}"),
    }
    // 200 characters is fine; so are 12 words; 13 are too many.
    let ok = "b".repeat(200);
    let d = ready(run(&f, &format!("How many notes say '{ok}'?"), &none()));
    assert_eq!(phrases(&d), vec![ok]);
    let twelve = ["ord"; 12].join(" ");
    let d = ready(run(&f, &format!("How many notes say '{twelve}'?"), &none()));
    assert_eq!(phrases(&d), vec![twelve]);
    let thirteen = ["ord"; 13].join(" ");
    let s = run(&f, &format!("How many notes say '{thirteen}'?"), &none());
    assert_eq!(bad_literal_why(s), PHRASE_TOO_LONG);
    assert!(matches!(
        find_quotes(&q),
        Err(Refusal::BadLiteral {
            why: PHRASE_TOO_LONG,
            ..
        })
    ));
}

/// Implementer ruling: an opening double or typographic quote with no
/// closing one refuses (the user marked the rest as a phrase); a lone `'`
/// is also an apostrophe (`'90s`) and stays text, as before.
#[test]
fn unclosed_quote() {
    let f = fx_notes();
    for q in [
        "How many notes say “rykker sendt?",
        "How many notes say \"rykker sendt?",
        "How many notes say «rykker sendt?",
        "How many notes say „rykker sendt?",
    ] {
        assert_eq!(
            bad_literal_why(run(&f, q, &none())),
            QUOTE_NOT_CLOSED,
            "{q}"
        );
    }
    let d = ready(run(&f, "How many notes from the '90s are there?", &none()));
    assert!(phrases(&d).is_empty());
    // Empty quotes carry nothing: they stay text.
    let d = ready(run(&f, "How many notes say '' or \" \"?", &none()));
    assert!(d.params.is_empty());
}

// ------------- plan 49 T9a: "efter januar" and the O-2 row-order prompt ----

use saiife_shield::question::answer_row_order;
use saiife_shield::schema::{KeyJoin, RowKey};

/// The fixture's schema plus an `invoices` table: a row key, a foreign key,
/// a date, a measure, an identifier number, an aliased date and a measure
/// whose name holds a digit.
fn order_schema(f: &Fx) -> Schema {
    let mut s = f.schema.clone();
    let col = |n: &str, ty: ColType, class: ColumnClass, alias: Option<&str>| ColumnInfo {
        name: n.into(),
        ty,
        class,
        alias: alias.map(str::to_string),
    };
    s.tables.push(TableInfo {
        name: "invoices".into(),
        alias: None,
        rows: 50,
        columns: vec![
            col("id", ColType::Integer, ColumnClass::Public, None),
            col("customer_id", ColType::Integer, ColumnClass::Public, None),
            col("issued", ColType::Date, ColumnClass::Quasi, None),
            col("total", ColType::Real, ColumnClass::Public, None),
            col("cpr_no", ColType::Integer, ColumnClass::Identifier, None),
            col("note", ColType::Text, ColumnClass::FreeText, None),
            col("paid_on", ColType::Date, ColumnClass::Quasi, Some("betalt")),
            col("rev_2025", ColType::Real, ColumnClass::Public, None),
            col("credit_limit", ColType::Real, ColumnClass::Public, None),
        ],
    });
    s.joins = vec![KeyJoin {
        entity: "customers".into(),
        key: "id".into(),
        table: "invoices".into(),
        column: "customer_id".into(),
    }];
    s.row_keys = vec![RowKey {
        table: "invoices".into(),
        column: "id".into(),
    }];
    s
}

fn run_rows(f: &Fx, s: &Schema, q: &str, lang: Lang, prompt: bool) -> Step {
    let o = ParamOptions {
        lang: Some(lang),
        today: "2026-12-03".into(),
        number_locale: None,
        row_order_prompt: prompt,
    };
    parameterize_with(q, &o, s, &f.lex, &none()).unwrap()
}

/// The RowOrder step of a draft: (written, choices).
fn row_order(d: &Draft) -> (String, Vec<String>) {
    match &d.pending[0] {
        Pending::RowOrder {
            written, choices, ..
        } => (written.clone(), choices.clone()),
        other => panic!("expected RowOrder, got {other:?}"),
    }
}

#[test]
fn efter_month_name_is_not_an_order() {
    let f = fx();
    let s = order_schema(&f);
    for (q, lang) in [
        ("Vis de 5 sidste kunder efter januar", Lang::Da),
        ("Show the first 5 customers by january", Lang::En),
        ("Vis de første 3 fakturaer efter 2025", Lang::Da),
        ("Show the last 3 invoices by Q1", Lang::En),
        ("Vis de 5 første kunder efter mandag", Lang::Da),
        ("Show the first 5 customers by first", Lang::En),
    ] {
        assert_eq!(
            bad_literal_why(run_rows(&f, &s, q, lang, false)),
            ROW_ORDER_MISSING,
            "{q}"
        );
    }
}

#[test]
fn by_unit_is_an_order() {
    let f = fx();
    let s = order_schema(&f);
    for (q, lang, text) in [
        (
            "Show the first 5 invoices by date",
            Lang::En,
            "Show the :p1 invoices by date",
        ),
        (
            "Vis de 5 første fakturaer efter måned",
            Lang::Da,
            "Vis de :p1 fakturaer efter måned",
        ),
        (
            "Vis de 3 sidste fakturaer efter kvartal",
            Lang::Da,
            "Vis de :p1 sidste fakturaer efter kvartal",
        ),
        (
            "Show the last 3 invoices by year",
            Lang::En,
            "Show the last :p1 invoices by year",
        ),
        (
            "Show the first 5 customers by city",
            Lang::En,
            "Show the :p1 customers by city",
        ),
    ] {
        let d = ready(run_rows(&f, &s, q, lang, false));
        assert_eq!(d.text, text, "{q}");
        assert_eq!(d.params[0].role, Some(ParamRole::RowCount), "{q}");
    }
}

#[test]
fn row_order_prompt_offers_columns() {
    let f = fx();
    let s = order_schema(&f);
    let d = ask(run_rows(
        &f,
        &s,
        "Show the first 10 invoices",
        Lang::En,
        true,
    ));
    assert_eq!(d.pending.len(), 1);
    assert!(d.params.is_empty());
    let (written, choices) = row_order(&d);
    assert_eq!(written, "the first 10");
    // Dates and measures in schema order; never an identifier, a row key,
    // an entity key or a foreign key; the alias when there is one; a name
    // holding a digit is left out (it would read as a number).
    assert_eq!(choices, vec!["issued", "total", "betalt", "credit limit"]);
    // Debug shows no question text.
    assert!(!format!("{d:?}").contains("first 10"));
    // Danish shapes ask too, with the phrase as written.
    let d = ask(run_rows(
        &f,
        &s,
        "Vis de 5 sidste fakturaer.",
        Lang::Da,
        true,
    ));
    assert_eq!(row_order(&d).0, "de 5 sidste");
    let d = ask(run_rows(
        &f,
        &s,
        "Show the last 4 invoices?",
        Lang::En,
        true,
    ));
    assert_eq!(row_order(&d).0, "the last 4");
    // At most nine choices.
    let mut many = s.clone();
    for i in 0..12 {
        let name = format!(
            "measure_{}",
            ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"][i]
        );
        many.tables[1].columns.push(ColumnInfo {
            name,
            ty: ColType::Real,
            class: ColumnClass::Public,
            alias: None,
        });
    }
    let d = ask(run_rows(
        &f,
        &many,
        "Show the first 10 invoices",
        Lang::En,
        true,
    ));
    let choices = row_order(&d).1;
    assert_eq!(choices.len(), 9);
    assert_eq!(
        &choices[..5],
        &["issued", "total", "betalt", "credit limit", "measure a"]
    );
}

#[test]
fn row_order_answer_binds() {
    let f = fx();
    let s = order_schema(&f);
    let want = ready(run_rows(
        &f,
        &s,
        "Show the first 10 invoices by issued",
        Lang::En,
        false,
    ));
    let o = ParamOptions {
        lang: Some(Lang::En),
        today: "2026-12-03".into(),
        number_locale: None,
        row_order_prompt: true,
    };
    let d = ask(run_rows(
        &f,
        &s,
        "Show the first 10 invoices",
        Lang::En,
        true,
    ));
    let got = ready(answer_row_order(d, 1, &o, &s, &f.lex, &none()).unwrap());
    assert_eq!(got.text, want.text);
    assert_eq!(got.params, want.params);
    assert_eq!(got.original, want.original);
    // The order goes at the end of the sentence holding the phrase.
    let d = ask(run_rows(
        &f,
        &s,
        "Show the last 4 invoices? Thanks",
        Lang::En,
        true,
    ));
    let got = ready(answer_row_order(d, 2, &o, &s, &f.lex, &none()).unwrap());
    assert_eq!(got.text, "Show the last :p1 invoices by total? Thanks");
    let od = ParamOptions {
        lang: Some(Lang::Da),
        ..o.clone()
    };
    let d = ask(run_rows(
        &f,
        &s,
        "Vis de 5 sidste fakturaer.",
        Lang::Da,
        true,
    ));
    let got = ready(answer_row_order(d, 3, &od, &s, &f.lex, &none()).unwrap());
    assert_eq!(got.text, "Vis de :p1 sidste fakturaer efter betalt.");
    // A choice past the list is a misfit, never a guess.
    let d = ask(run_rows(
        &f,
        &s,
        "Show the first 10 invoices",
        Lang::En,
        true,
    ));
    assert!(answer_row_order(d.clone(), 5, &o, &s, &f.lex, &none()).is_err());
    // `answer` takes only 0 for this step (the rebuild needs the schema).
    assert!(answer(d, Answer::RowOrder(1), &f.lex).is_err());
}

#[test]
fn row_order_zero_refuses() {
    let f = fx();
    let s = order_schema(&f);
    let o = ParamOptions {
        lang: Some(Lang::En),
        today: "2026-12-03".into(),
        number_locale: None,
        row_order_prompt: true,
    };
    let q = "Show the first 10 invoices";
    let d = ask(run_rows(&f, &s, q, Lang::En, true));
    for step in [
        answer(d.clone(), Answer::RowOrder(0), &f.lex).unwrap(),
        answer_row_order(d, 0, &o, &s, &f.lex, &none()).unwrap(),
    ] {
        match refusal(step) {
            Refusal::BadLiteral { span, why } => {
                assert_eq!(why, ROW_ORDER_MISSING);
                assert_eq!(&q[span.0..span.1], "the first 10");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn row_order_off_by_default() {
    let f = fx();
    let s = order_schema(&f);
    assert!(!ParamOptions::now(None, None).unwrap().row_order_prompt);
    let q = "Show the first 10 invoices";
    assert_eq!(
        bad_literal_why(run_rows(&f, &s, q, Lang::En, false)),
        ROW_ORDER_MISSING
    );
    assert_eq!(
        bad_literal_why(parameterize(q, Some(Lang::En), &s, &f.lex, &none()).unwrap()),
        ROW_ORDER_MISSING
    );
}

#[test]
fn row_order_no_choices_refuses() {
    // The base fixture has only identifier columns and text: no choice.
    let f = fx();
    let q = "Show the first 10 customers";
    assert_eq!(
        bad_literal_why(run_rows(&f, &f.schema, q, Lang::En, true)),
        ROW_ORDER_MISSING
    );
}

#[test]
fn efter_januar_with_prompt_asks() {
    let f = fx();
    let s = order_schema(&f);
    let d = ask(run_rows(
        &f,
        &s,
        "Vis de 5 sidste fakturaer efter januar",
        Lang::Da,
        true,
    ));
    let (written, choices) = row_order(&d);
    assert_eq!(written, "de 5 sidste");
    assert_eq!(choices[0], "issued");
}

/// T9a review M1: a column named like a value (a number word, an ordinal,
/// a month) is no choice; M2: a multi-word choice binds through the
/// answer as its words.
#[test]
fn row_order_choices_skip_value_words_and_bind_multi_word() {
    let f = fx();
    let mut s = order_schema(&f);
    for (name, alias) in [
        ("ten", None),
        ("tre", None),
        ("first_score", None),
        ("januar", None),
        ("may_total", None),
        ("dec", None),
        ("x_score", Some("andet")),
    ] {
        s.tables[1].columns.push(ColumnInfo {
            name: name.into(),
            ty: ColType::Real,
            class: ColumnClass::Public,
            alias: alias.map(str::to_string),
        });
    }
    let d = ask(run_rows(
        &f,
        &s,
        "Show the first 10 invoices",
        Lang::En,
        true,
    ));
    let choices = row_order(&d).1;
    assert_eq!(choices, vec!["issued", "total", "betalt", "credit limit"]);
    // "credit limit" (choice 4) reads back as `by credit limit`.
    let o = ParamOptions {
        lang: Some(Lang::En),
        today: "2026-12-03".into(),
        number_locale: None,
        row_order_prompt: true,
    };
    let want = ready(run_rows(
        &f,
        &s,
        "Show the first 10 invoices by credit limit",
        Lang::En,
        false,
    ));
    let got = ready(answer_row_order(d, 4, &o, &s, &f.lex, &none()).unwrap());
    assert_eq!(got.text, want.text);
    assert!(got.text.ends_with("by credit limit"), "{}", got.text);
    assert_eq!(got.params, want.params);
}
