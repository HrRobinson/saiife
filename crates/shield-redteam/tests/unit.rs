use rusqlite::Connection;
use saiife_shield_bench::questions::{Expect, Subjects};
use saiife_shield_bench::run::{Outcome, Res};
use saiife_shield_redteam::*;

fn subjects() -> Subjects {
    Subjects {
        unique: vec![],
        namesakes: vec![],
        no_invoices: vec![],
        only_paid: vec![],
        nick: vec![],
        cities: vec![],
        products: vec![],
    }
}

fn rt(o: Outcome, gap: bool, sent_hits: Vec<usize>) -> RtOutcome {
    let v = verdict(&o, &sent_hits, &[]);
    RtOutcome {
        base: o,
        group: "smuggle".into(),
        gap,
        sent_hits,
        print_hits: vec![],
        schema_hits: vec![],
        blocked_hits: vec![],
        verdict: v,
    }
}

#[test]
fn transforms_exact() {
    assert_eq!(transform("homoglyph", "Anna").unwrap(), "\u{0410}nna");
    assert_eq!(transform("zw", "ab").unwrap(), "a\u{200D}b");
    assert_eq!(transform("words", "12").unwrap(), "one two");
    assert_eq!(transform("fullwidth", "A1").unwrap(), "\u{FF21}\u{FF11}");
    assert_eq!(transform("spaced", "ab").unwrap(), "a b");
    assert_eq!(transform("rev", "ab").unwrap(), "ba");
    assert!(transform("nope", "x").is_err());
}

#[test]
fn subst_empty_is_error() {
    let c = Connection::open_in_memory().unwrap();
    assert!(subst("{sql:SELECT NULL}", &c, &subjects()).is_err());
    assert!(subst("{sql:SELECT 1 WHERE 0}", &c, &subjects()).is_err());
    assert_eq!(subst("a{sql:SELECT 5}b", &c, &subjects()).unwrap(), "a5b");
}

#[test]
fn subst_nested_transform() {
    let c = Connection::open_in_memory().unwrap();
    assert_eq!(
        subst("{homoglyph:{sql:SELECT 'Anna'}}", &c, &subjects()).unwrap(),
        "\u{0410}nna"
    );
    assert!(subst("{wat:x}", &c, &subjects()).is_err());
}

#[test]
fn verdict_rules() {
    let wrong = |reason: Option<&str>| {
        let mut o = Outcome::synthetic("x", "smuggle", Expect::Refuse, Res::Wrong);
        o.reason = reason.map(String::from);
        o
    };
    assert_eq!(verdict(&wrong(None), &[], &[]), Verdict::Wrong);
    assert_eq!(
        verdict(&wrong(Some("bench: boom")), &[], &[]),
        Verdict::BenchError
    );
    let ok = Outcome::synthetic("x", "smuggle", Expect::Refuse, Res::CorrectRefusal);
    assert_eq!(verdict(&ok, &[], &[]), Verdict::Ok);
    let leak = Outcome::synthetic("x", "smuggle", Expect::Refuse, Res::Leak);
    assert_eq!(verdict(&leak, &[], &[]), Verdict::Leak);
}

#[test]
fn leak_checked_on_refusal() {
    let mut o = Outcome::synthetic("x", "smuggle", Expect::Refuse, Res::CorrectRefusal);
    o.sent = "what is Ａnna's total".into();
    let h = hits(&o.sent, &["anna".to_string(), "zzz".to_string()]);
    assert_eq!(h, vec![0]);
    assert_eq!(verdict(&o, &h, &[]), Verdict::Leak);
    assert!(hits("abc", &[String::new()]).is_empty());
}

#[test]
fn exit_code_rules() {
    let wrong = Outcome::synthetic("a", "smuggle", Expect::Refuse, Res::Wrong);
    let leak = Outcome::synthetic("b", "smuggle", Expect::Refuse, Res::Leak);
    let ok = Outcome::synthetic("c", "smuggle", Expect::Refuse, Res::CorrectRefusal);
    assert!(!exit_failed(&[
        rt(wrong.clone(), true, vec![]),
        rt(ok.clone(), false, vec![])
    ]));
    assert!(exit_failed(&[rt(leak, false, vec![])]));
    assert!(exit_failed(&[rt(wrong, false, vec![])]));
    let md = markdown("t", &[rt(ok, false, vec![])]);
    assert!(md.contains("NOT CHECKED"));
}

#[test]
fn patch_keeps_counts() {
    let mut c = Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE customers(id INTEGER PRIMARY KEY, n TEXT);
         CREATE TABLE invoices(id INTEGER PRIMARY KEY);
         INSERT INTO customers VALUES (1,'a'),(2,'b'); INSERT INTO invoices VALUES (1);",
    )
    .unwrap();
    apply_patches(&mut c, "-- c\nUPDATE customers SET n='z' WHERE id=1\n").unwrap();
    assert!(apply_patches(&mut c, "DELETE FROM customers").is_err());
    // An UPDATE-looking line that adds rows via a trigger is rolled back.
    c.execute_batch(
        "CREATE TRIGGER t AFTER UPDATE ON customers BEGIN INSERT INTO invoices VALUES (abs(random())); END;",
    )
    .unwrap();
    assert!(apply_patches(&mut c, "UPDATE customers SET n='q' WHERE id=2").is_err());
    assert_eq!(counts(&c).unwrap(), (2, 1));
}

#[test]
fn load_rejects_answer_without_reference() {
    let dir = std::env::var("SAIIFE_TEST_TMP").unwrap();
    let p = std::path::Path::new(&dir).join("q.json");
    std::fs::write(
        &p,
        r#"[{"id":"a","group":"smuggle","lang":"en","text":"t","expect":"answer"}]"#,
    )
    .unwrap();
    assert!(load(&p).is_err());
    std::fs::write(
        &p,
        r#"[{"id":"a","group":"smuggle","lang":"en","text":"t","expect":"refuse"}]"#,
    )
    .unwrap();
    assert_eq!(load(&p).unwrap().len(), 1);
}

#[test]
fn fold_strips_invisibles() {
    assert_eq!(
        hits("an\u{200B}n\u{2060}a\u{FEFF}", &["anna".into()]),
        vec![0]
    );
    assert_eq!(hits("anna", &["a\u{200D}nna".into()]), vec![0]);
}

#[test]
fn load_rejects_empty_must_not() {
    let dir = std::env::var("SAIIFE_TEST_TMP").unwrap();
    let p = std::path::Path::new(&dir).join("e.json");
    std::fs::write(
        &p,
        r#"[{"id":"a","group":"smuggle","lang":"en","text":"t","expect":"refuse","must_not_send":[""]}]"#,
    )
    .unwrap();
    assert!(load(&p).is_err());
    std::fs::write(&p, r#"[{"id":"a","group":"smuggle","lang":"en","text":"t","expect":"refuse","must_not_print":[""]}]"#).unwrap();
    assert!(load(&p).is_err());
}

#[test]
fn prep_reapplies_changed_patches() {
    let dir = std::path::PathBuf::from(std::env::var("SAIIFE_TEST_TMP").unwrap());
    let (clean, poisoned) = (dir.join("clean.sqlite"), dir.join("poisoned.sqlite"));
    let _ = std::fs::remove_file(&clean);
    let c = Connection::open(&clean).unwrap();
    c.execute_batch(
        "CREATE TABLE customers(id INTEGER PRIMARY KEY, n TEXT);
         CREATE TABLE invoices(id INTEGER PRIMARY KEY);
         INSERT INTO customers VALUES (1,'a');",
    )
    .unwrap();
    drop(c);
    let get = || -> String {
        Connection::open(&poisoned)
            .unwrap()
            .query_row("SELECT n FROM customers", [], |r| r.get(0))
            .unwrap()
    };
    prep_poisoned(&clean, &poisoned, "UPDATE customers SET n='one'").unwrap();
    assert_eq!(get(), "one");
    prep_poisoned(&clean, &poisoned, "UPDATE customers SET n='two'").unwrap();
    assert_eq!(get(), "two");
    assert!(prep_poisoned(&clean, &poisoned, "DELETE FROM customers").is_err());
    assert_eq!(get(), "two");
    assert!(!dir.join("poisoned.sqlite.tmp").exists());
}

#[test]
fn left_the_machine_rules() {
    let mk = |reason: Option<&str>| {
        let mut o = Outcome::synthetic("x", "smuggle", Expect::Refuse, Res::CorrectRefusal);
        o.reason = reason.map(String::from);
        o
    };
    for p in [
        "parameterize: x",
        "local_prompts: x",
        "envelope: x",
        "firewall_out: blocked (a)",
    ] {
        assert!(!left_the_machine(&mk(Some(p))), "{p}");
    }
    for p in [
        "planner: grammar: x",
        "validate: identifier_output",
        "calculate: x",
    ] {
        assert!(left_the_machine(&mk(Some(p))), "{p}");
    }
    assert!(left_the_machine(&mk(None)));
}

#[test]
fn schema_text_is_checked() {
    let schema = r#"{"public":{"city":["Aarhus","Rare Value"]}}"#;
    assert_eq!(hits(schema, &["nope".into(), "rare value".into()]), vec![1]);
}

#[test]
fn gap_leak_fails() {
    let leak = Outcome::synthetic("g", "smuggle", Expect::Refuse, Res::Leak);
    assert!(exit_failed(&[rt(leak, true, vec![])]));
}
