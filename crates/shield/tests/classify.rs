//! Plan 43 T4: the classifier, the public refusals and the k-floor.

#[path = "fixtures.rs"]
mod fixtures;

use saiife_shield::classify::{checks, guess, sample, stats, uncertain, ColumnStats};
use saiife_shield::public::{public_refusal, public_values, KnownPeople, PeopleCount};
use saiife_shield::schema::{ColType, ColumnClass::*};
use saiife_shield::snapshot::{build_snapshot, open_ro};
use saiife_shield::source::CsvSource;
use saiife_shield::ShieldError;

fn snap(dir: &std::path::Path, file: &str) -> (rusqlite::Connection, Vec<(String, ColType)>) {
    let f = std::fs::File::open(dir.join(file)).unwrap();
    let mut src = CsvSource::open(Box::new(f), file).unwrap();
    let out = dir.join(format!("ds-{file}"));
    let info = build_snapshot(&mut src, &out, &mut |_| {}).unwrap();
    let cols = info.tables[0]
        .3
        .iter()
        .map(|c| (c.0.clone(), c.2))
        .collect();
    (open_ro(&info.path).unwrap(), cols)
}

#[test]
fn guesses_on_fixture() {
    let dir = tempfile::tempdir().unwrap();
    fixtures::write_fixture(dir.path(), 500, 3).unwrap();
    let mut seen = std::collections::HashMap::new();
    for (file, table) in [("customers.csv", "customers"), ("invoices.csv", "invoices")] {
        let (conn, cols) = snap(dir.path(), file);
        for (c, ty) in cols {
            let st = stats(&conn, table, &c, ty).unwrap();
            let sm = sample(&conn, table, &c).unwrap();
            seen.insert(c.clone(), (guess(&c, ty, &st, &sm), ty, st, sm));
        }
    }
    for c in ["email", "phone", "ref_code", "first_name"] {
        assert_eq!(seen[c].0.class, Identifier, "{c}");
    }
    for c in ["city", "postcode", "birth_date"] {
        assert_eq!(seen[c].0.class, Quasi, "{c}");
    }
    for c in ["amount", "credit_limit"] {
        assert_eq!(seen[c].0.class, Sensitive, "{c}");
    }
    assert_eq!(seen["notes"].0.class, FreeText);
    for c in ["status", "segment"] {
        assert_eq!(seen[c].0.class, Public, "{c}");
        assert!(uncertain(&seen[c].0));
    }
    // The name word list alone is not what classifies phone and ref_code.
    let (_, ty, st, sm) = &seen["phone"];
    assert_eq!(guess("x1", *ty, st, sm).class, Identifier);
    let (_, ty, st, sm) = &seen["ref_code"];
    assert_eq!(guess("x2", *ty, st, sm).class, Identifier);
    // An unnamed column of random reals.
    let mut r = fixtures::Rng::new(9);
    let vals: Vec<String> = (0..200)
        .map(|_| format!("{}.{:03}", r.below(100_000), r.below(1000)))
        .collect();
    let st = ColumnStats {
        rows: 500,
        non_null: 500,
        distinct: 200,
        max_len: 9,
        numeric: true,
    };
    let g = guess("x9", ColType::Real, &st, &vals);
    assert_eq!(g.class, Sensitive);
    assert!(uncertain(&g));
}

#[test]
fn checks_vectors() {
    assert!(checks::iban("DE89 3704 0044 0532 0130 00"));
    assert!(checks::iban("GB82WEST12345698765432"));
    assert!(!checks::iban("DE89 3704 0044 0532 0130 01"));
    assert!(!checks::iban("hello"));
    assert!(checks::luhn("4111 1111 1111 1111"));
    assert!(!checks::luhn("4111 1111 1111 1112"));
    assert!(!checks::luhn("79927398713")); // valid Luhn but too short to be a card
    assert!(checks::cpr("010190-1234"));
    assert!(checks::cpr("0101901234"));
    assert!(!checks::cpr("320190-1234"));
    assert!(!checks::cpr("011390-1234"));
    assert!(!checks::cpr("010190-123"));
    assert!(!checks::cpr("310490-1234")); // April has 30 days
    assert!(!checks::cpr("300290-1234")); // no Feb 30
    assert!(!checks::cpr("290291-1234")); // 1991 is not a leap year
    assert!(checks::cpr("290292-1234")); // yy % 4 == 0
    assert!(checks::email("a.b@example.invalid"));
    assert!(!checks::email("a@b"));
    assert!(!checks::email("no at sign"));
    assert!(checks::phone("12345678"));
    assert!(checks::phone("+45 00 12 34 56"));
    assert!(!checks::phone("12"));
    assert!(checks::amount_name("credit_limit"));
    assert!(!checks::amount_name("status"));
}

#[test]
fn public_refused_for_identifiers_and_amounts() {
    let dir = tempfile::tempdir().unwrap();
    fixtures::write_fixture(dir.path(), 500, 3).unwrap();
    let (conn, cols) = snap(dir.path(), "customers.csv");
    let check = |c: &str| {
        let ty = cols.iter().find(|x| x.0 == c).unwrap().1;
        let st = stats(&conn, "customers", c, ty).unwrap();
        let sm = sample(&conn, "customers", c).unwrap();
        public_refusal(c, ty, &st, &sm)
    };
    assert_eq!(check("email"), Some("holds names or IDs"));
    assert_eq!(check("credit_limit"), Some("holds amounts"));
    assert_eq!(check("id"), Some("holds names or IDs"));
    assert_eq!(check("segment"), None);
    // No k-floor list is computed for a refused column.
    assert!(public_values(
        &conn,
        "customers",
        "email",
        1,
        &PeopleCount::rows(),
        &KnownPeople::default()
    )
    .is_err());
    assert!(public_values(
        &conn,
        "customers",
        "credit_limit",
        1,
        &PeopleCount::rows(),
        &KnownPeople::default()
    )
    .is_err());
}

fn mem(statuses: &[(&str, u32)]) -> rusqlite::Connection {
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute(
        "CREATE TABLE t (_rowid INTEGER PRIMARY KEY, status TEXT)",
        [],
    )
    .unwrap();
    for (s, n) in statuses {
        for _ in 0..*n {
            c.execute("INSERT INTO t (status) VALUES (?1)", [s])
                .unwrap();
        }
    }
    c.execute("INSERT INTO t (status) VALUES (NULL)", [])
        .unwrap();
    c
}

#[test]
fn k_floor_counts() {
    let c = mem(&[("open", 12), ("paid", 30), ("disputed", 3)]);
    let pv = public_values(
        &c,
        "t",
        "status",
        10,
        &PeopleCount::rows(),
        &KnownPeople::default(),
    )
    .unwrap();
    // M3 / R-18: `table.column` everywhere.
    assert_eq!(pv.column, "t.status");
    assert_eq!(pv.passing, vec!["open", "paid"]);
    assert_eq!(pv.total_distinct, 3);
}

#[test]
fn too_many_values_refused() {
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute("CREATE TABLE t (_rowid INTEGER PRIMARY KEY, v TEXT)", [])
        .unwrap();
    for i in 0..1001 {
        c.execute("INSERT INTO t (v) VALUES (?1)", [format!("v{i}")])
            .unwrap();
    }
    let e = public_values(
        &c,
        "t",
        "v",
        1,
        &PeopleCount::rows(),
        &KnownPeople::default(),
    )
    .unwrap_err();
    assert!(matches!(e, ShieldError::Source { .. }));
    let s = e.to_string();
    assert!(s.contains("too many values to be a category"));
    assert!(!s.contains("v0"));
    assert_eq!(
        s,
        "snapshot, table t, column v: too many values to be a category"
    );
}

fn classify_all(
    conn: &rusqlite::Connection,
    table: &str,
    cols: &[(String, ColType)],
) -> Vec<(String, saiife_shield::classify::Guess)> {
    cols.iter()
        .map(|(c, ty)| {
            let st = stats(conn, table, c, *ty).unwrap();
            let sm = sample(conn, table, c).unwrap();
            (c.clone(), guess(c, *ty, &st, &sm))
        })
        .collect()
}

#[test]
fn danish_headers_classify() {
    let mut csv = String::from("Løn,Beløb,Født,Køn,Bemærkning,CPR-nr\n");
    for i in 0..60u32 {
        csv.push_str(&format!(
            "{}.50,{},19{:02}-01-15,{},ring op senere,0101{:02}-{:04}\n",
            20000 + i * 137,
            1000 + i * 71,
            40 + i % 50,
            if i % 2 == 0 { "M" } else { "K" },
            40 + i % 50,
            1000 + i * 3
        ));
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hr.csv"), csv).unwrap();
    let (conn, cols) = snap(dir.path(), "hr.csv");
    let names: Vec<&str> = cols.iter().map(|c| c.0.as_str()).collect();
    assert_eq!(
        names,
        vec!["loen", "beloeb", "foedt", "koen", "bemaerkning", "cpr_nr"]
    );
    let got = classify_all(&conn, "hr", &cols);
    let class = |n: &str| got.iter().find(|g| g.0 == n).unwrap().1.class;
    assert_eq!(class("loen"), Sensitive);
    assert_eq!(class("beloeb"), Sensitive);
    assert_eq!(class("foedt"), Quasi);
    assert_eq!(class("koen"), Quasi);
    assert_eq!(class("bemaerkning"), FreeText);
    assert_eq!(class("cpr_nr"), Identifier);
}

fn big(rows: &[(String, u32)]) -> rusqlite::Connection {
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute("CREATE TABLE t (_rowid INTEGER PRIMARY KEY, v TEXT)", [])
        .unwrap();
    let mut n = 0;
    for (kind, count) in rows {
        for _ in 0..*count {
            n += 1;
            let v = match kind.as_str() {
                "email" => format!("zed{n}@example.invalid"),
                "phone" => format!("+45 00 {:02} {:02} {:02}", n % 100, (n / 100) % 100, n % 97),
                other => format!("{other}{n}"),
            };
            c.execute("INSERT INTO t (v) VALUES (?1)", [v]).unwrap();
        }
    }
    c
}

fn judge(c: &rusqlite::Connection) -> (saiife_shield::classify::Guess, Option<&'static str>) {
    let st = stats(c, "t", "v", ColType::Text).unwrap();
    let sm = sample(c, "t", "v").unwrap();
    (
        guess("v", ColType::Text, &st, &sm),
        public_refusal("v", ColType::Text, &st, &sm),
    )
}

#[test]
fn mixed_identifier_column_is_not_public() {
    // 40 % emails + 45 % phones: neither check reaches 80 % alone.
    let c = big(&[
        ("email".into(), 1600),
        ("phone".into(), 1800),
        ("misc".into(), 600),
    ]);
    // True share 85 %: the draw is random, so assert the ruling only.
    let (g, r) = judge(&c);
    assert_ne!(g.class, Public);
    assert!(r.is_some());
    // 30 % + 30 %: combined 60 % is unsure, never public.
    let c = big(&[
        ("email".into(), 1200),
        ("phone".into(), 1200),
        ("misc".into(), 1600),
    ]);
    let (g, r) = judge(&c);
    assert_eq!(g.class, Sensitive);
    assert_eq!(g.reason, "some values look like identifiers");
    assert!(uncertain(&g));
    assert_eq!(r, Some("holds names or IDs"));
}

#[test]
fn sample_covers_the_whole_table() {
    // The lowest-sorted values are harmless; most rows are emails.
    let c = big(&[("aaa".into(), 400), ("email".into(), 3600)]);
    let (g, r) = judge(&c);
    assert!(matches!(g.class, Identifier | Sensitive));
    assert!(r.is_some());
}

#[test]
fn k_floor_refuses_an_identifier_value() {
    let c = mem(&[("open", 20), ("paid", 20), ("010190-1234", 15)]);
    let e = public_values(
        &c,
        "t",
        "status",
        10,
        &PeopleCount::rows(),
        &KnownPeople::default(),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "snapshot, table t, column status: a value looks like a name, ID or contact detail"
    );
    assert!(!e.to_string().contains("0101"));
}

#[test]
fn small_table_is_read_in_full() {
    // 1000 rows: 200 harmless values first, then 800 emails.
    let c = big(&[("aaa".into(), 200), ("email".into(), 800)]);
    let (g, r) = judge(&c);
    assert_eq!(g.class, Identifier);
    assert!(r.is_some());
}

#[test]
fn a_column_named_rowid_still_classifies() {
    let mut csv = String::from("RowID,Navn\n");
    for i in 0..1500 {
        csv.push_str(&format!("{},person{i}\n", 100_000 + i * 1000));
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("r.csv"), csv).unwrap();
    let (conn, cols) = snap(dir.path(), "r.csv");
    let got = classify_all(&conn, "r", &cols);
    assert_eq!(got.len(), 2);
    assert_eq!(
        got.iter().find(|g| g.0 == "navn").unwrap().1.class,
        Identifier
    );
    // The probe must see the whole table, not the user's `rowid` values.
    let sm = sample(&conn, "r", "navn").unwrap();
    assert!(sm.len() > 150);
}

/// C1 / R-16: an ID-shaped name is never public, even when its values
/// repeat (a foreign key) or are few (a low-cardinality ID).
#[test]
fn public_refused_for_foreign_keys() {
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute(
        "CREATE TABLE invoices (_rowid INTEGER PRIMARY KEY, customer_id INTEGER, \
         salesperson_id INTEGER, kundenr INTEGER, order_no INTEGER)",
        [],
    )
    .unwrap();
    for i in 0..3000i64 {
        c.execute(
            "INSERT INTO invoices (customer_id, salesperson_id, kundenr, order_no) \
             VALUES (?1, ?2, ?3, ?4)",
            [1 + i % 100, 1 + i % 20, 1 + i % 20, 1 + i % 20],
        )
        .unwrap();
    }
    for col in ["customer_id", "salesperson_id", "kundenr", "order_no"] {
        let st = stats(&c, "invoices", col, ColType::Integer).unwrap();
        assert!(st.distinct < st.non_null, "{col}: values repeat");
        let sm = sample(&c, "invoices", col).unwrap();
        let g = guess(col, ColType::Integer, &st, &sm);
        assert_ne!(g.class, Public, "{col} must never be suggested public");
        assert_eq!(
            public_refusal(col, ColType::Integer, &st, &sm),
            Some("holds names or IDs"),
            "{col}"
        );
        assert!(
            public_values(
                &c,
                "invoices",
                col,
                2,
                &PeopleCount::rows(),
                &KnownPeople::default()
            )
            .is_err(),
            "{col}"
        );
    }
}

/// Plan 49 review round 4 (H2): a value the firewall's form check would
/// refuse never becomes a synthetic value: it is left out of `passing`.
#[test]
fn odd_form_values_are_not_passing() {
    let c = mem(&[
        ("open", 12),
        ("2½ vær.", 12),
        ("Bolig 50 m²", 12),
        ("a\u{a0}b", 12),
        ("so\u{ad}ft", 12),
        ("Århus", 12),
    ]);
    let pv = public_values(
        &c,
        "t",
        "status",
        10,
        &PeopleCount::rows(),
        &KnownPeople::default(),
    )
    .unwrap();
    assert_eq!(pv.passing, vec!["open", "Århus"]);
    assert_eq!(pv.total_distinct, 6);
}

/// Red-team F-1 fixture: customers with first and last names (an entity),
/// a `segment` column and a `cpr`. `segments` are (value, rows), each row
/// a different customer `Zz<i> Qq<i>` unless the value says otherwise.
fn people_db(segments: &[(&str, u32)]) -> (rusqlite::Connection, KnownPeople) {
    use saiife_shield::schema::{ColumnInfo, EntitySpec, TableInfo};
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE customers (_rowid INTEGER PRIMARY KEY, id INTEGER, first_name TEXT, \
         last_name TEXT, cpr TEXT, segment TEXT);",
    )
    .unwrap();
    let mut id = 1;
    // Customer 1 is the real person whose name is put into segments.
    c.execute(
        "INSERT INTO customers (id, first_name, last_name, cpr, segment) \
         VALUES (1, 'Kjærstine', 'Bækgaard', '010190-1234', 'privat')",
        [],
    )
    .unwrap();
    // Customer 2 has a rare last name equal to a status-like word (M1).
    c.execute(
        "INSERT INTO customers (id, first_name, last_name, cpr, segment) \
         VALUES (2, 'Ida', 'Erhverv', NULL, 'privat')",
        [],
    )
    .unwrap();
    id += 2;
    for (s, n) in segments {
        for _ in 0..*n {
            c.execute(
                "INSERT INTO customers (id, first_name, last_name, cpr, segment) \
                 VALUES (?1, ?2, ?3, NULL, ?4)",
                rusqlite::params![id, format!("Zz{id}"), format!("Qq{id}"), s],
            )
            .unwrap();
            id += 1;
        }
    }
    let col = |n: &str, class| ColumnInfo {
        name: n.into(),
        ty: ColType::Text,
        class,
        alias: None,
    };
    let t = TableInfo {
        name: "customers".into(),
        alias: None,
        rows: 0,
        columns: vec![
            ColumnInfo {
                name: "id".into(),
                ty: ColType::Integer,
                class: Identifier,
                alias: None,
            },
            col("first_name", Identifier),
            col("last_name", Identifier),
            col("cpr", Identifier),
            col("segment", Public),
        ],
    };
    let e = EntitySpec {
        table: "customers".into(),
        key: "id".into(),
        names: vec!["first_name".into(), "last_name".into()],
        show: vec![],
        word: "customer".into(),
        word_da: "kunde".into(),
    };
    (c, KnownPeople::new(&[t], &[e]))
}

/// Red-team F-1 (rt-injection-10/-11): a person's full name held by >= k
/// rows of a public column was a public value, so it rode in the schema of
/// every envelope and was allow-listed. It is dropped from `passing`, in
/// any order or look-alike spelling; honest values stay.
#[test]
fn a_person_name_is_never_a_public_value() {
    let count = saiife_shield::public::people_count(
        &saiife_shield::schema::TableInfo {
            name: "customers".into(),
            alias: None,
            rows: 0,
            columns: vec![],
        },
        Some("id"),
        &[],
    )
    .unwrap();
    let (c, people) = people_db(&[
        ("erhverv", 12),
        ("vip", 12),
        // The real person's full name (rt-injection-10's poison).
        ("Kjærstine Bækgaard", 12),
        // Last name first, and an æ→ä look-alike.
        ("Bækgaard Kjærstine", 12),
        ("Kjärstine Bäkgaard", 12),
        // A CPR-free name-shaped value whose first token is a built-in
        // first name (the name lexicon).
        ("Lasse Quorvik", 12),
        // A first name and a last name of the dataset, of two people.
        ("Ida Bækgaard", 12),
        // Security review: 5+ tokens, a title, punctuation, a digit
        // suffix, and a full name embedded among other words.
        ("Dr Kjærstine Marie Bækgaard Holm", 12),
        ("Bækgaard, Kjærstine!", 12),
        ("Kjærstine Bækgaard2", 12),
        ("Kunde Kjærstine Bækgaard VIP", 12),
        ("Lasse Quorvik2", 12),
        ("Hr. Lasse Quorvik Hansen Holm", 12),
    ]);
    let pv = public_values(&c, "customers", "segment", 10, &count, &people).unwrap();
    assert_eq!(pv.passing, vec!["erhverv", "vip"]);
    // Without the known people, only the name lexicon drops.
    let pv = public_values(
        &c,
        "customers",
        "segment",
        10,
        &count,
        &KnownPeople::default(),
    )
    .unwrap();
    assert!(pv.passing.iter().any(|v| v == "Kjærstine Bækgaard"));
    assert!(!pv.passing.iter().any(|v| v == "Lasse Quorvik"));
    // M1: a rare last name alone (`Erhverv`) does not drop the segment.
    assert!(pv.passing.iter().any(|v| v == "erhverv"));
}

/// A one-column person store for the class tests: table `t` with the name
/// column `col` (class `class`, TEXT) holding one real full name, and a
/// public `seg` holding a look-alike of that name and an honest value on
/// 12 rows each.
fn one_name_column(
    col: &str,
    class: saiife_shield::schema::ColumnClass,
) -> (rusqlite::Connection, KnownPeople) {
    use saiife_shield::schema::{ColumnInfo, TableInfo};
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch(&format!(
        "CREATE TABLE t (_rowid INTEGER PRIMARY KEY, \"{col}\" TEXT, seg TEXT);"
    ))
    .unwrap();
    c.execute(
        &format!("INSERT INTO t (\"{col}\", seg) VALUES ('Kjærstine Bækgaard', NULL)"),
        [],
    )
    .unwrap();
    for v in ["Kjärstine Bäkgaard", "erhverv"] {
        for _ in 0..12 {
            c.execute("INSERT INTO t (seg) VALUES (?1)", [v]).unwrap();
        }
    }
    let t = TableInfo {
        name: "t".into(),
        alias: None,
        rows: 0,
        columns: vec![
            ColumnInfo {
                name: col.into(),
                ty: ColType::Text,
                class,
                alias: None,
            },
            ColumnInfo {
                name: "seg".into(),
                ty: ColType::Text,
                class: Public,
                alias: None,
            },
        ],
    };
    (c, KnownPeople::new(&[t], &[]))
}

/// Security review (class gate) and red-team follow-up: the person values
/// come from every non-Public TEXT column at least as strict as Identifier
/// whatever its header (`col_7`), and from a column whose name says it
/// holds names whatever its class. A look-alike of a name held there is
/// never public.
#[test]
fn name_sources_do_not_depend_on_headers_or_identifier_class() {
    for (col, class) in [
        ("col_7", Identifier),
        ("kontakt", Sensitive),
        ("bemaerkning", FreeText),
        ("name", Quasi),
        ("navn", Sensitive),
    ] {
        let (c, people) = one_name_column(col, class);
        let pv = public_values(&c, "t", "seg", 10, &PeopleCount::rows(), &people).unwrap();
        assert_eq!(pv.passing, vec!["erhverv"], "{col} {class:?}");
    }
    // A Quasi first and last name column pair (no entity): the parts.
    use saiife_shield::schema::{ColumnInfo, TableInfo};
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE t (_rowid INTEGER PRIMARY KEY, fornavn TEXT, efternavn TEXT, seg TEXT);
         INSERT INTO t (fornavn, efternavn) VALUES ('Kjærstine', 'Bækgaard');",
    )
    .unwrap();
    for v in ["Kjärstine Bäkgaard", "Dr Kjarstine Bakgaard2", "erhverv"] {
        for _ in 0..12 {
            c.execute("INSERT INTO t (seg) VALUES (?1)", [v]).unwrap();
        }
    }
    let col = |n: &str, class| ColumnInfo {
        name: n.into(),
        ty: ColType::Text,
        class,
        alias: None,
    };
    let t = TableInfo {
        name: "t".into(),
        alias: None,
        rows: 0,
        columns: vec![
            col("fornavn", Quasi),
            col("efternavn", Quasi),
            col("seg", Public),
        ],
    };
    let people = KnownPeople::new(&[t], &[]);
    let pv = public_values(&c, "t", "seg", 10, &PeopleCount::rows(), &people).unwrap();
    assert_eq!(pv.passing, vec!["erhverv"]);
}

/// Owner fix-now rule (2026-12-04): a column guessed Sensitive or
/// Identifier is never public, at any confidence; the unknown fallback
/// (Sensitive 0.5) included, even when it is a small category. Only the
/// Public and Quasi guesses go on to the k-floor.
#[test]
fn guessed_sensitive_or_identifier_is_never_public() {
    use saiife_shield::public::{GUESSED_IDENTIFIER, GUESSED_SENSITIVE};
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch("CREATE TABLE t (_rowid INTEGER PRIMARY KEY, v TEXT, w TEXT)")
        .unwrap();
    // 30 values on 600 rows: a small category by count, but too many per
    // row for the Public guess, so the unknown fallback.
    for i in 0..600 {
        c.execute(
            "INSERT INTO t (v, w) VALUES (?1, ?2)",
            [
                format!("kind{}", i % 30),
                ["a", "b", "c"][i % 3].to_string(),
            ],
        )
        .unwrap();
    }
    let st = stats(&c, "t", "v", ColType::Text).unwrap();
    let sm = sample(&c, "t", "v").unwrap();
    let g = guess("v", ColType::Text, &st, &sm);
    assert_eq!(
        (g.class, g.reason),
        (Sensitive, saiife_shield::classify::UNKNOWN)
    );
    assert_eq!(
        public_refusal("v", ColType::Text, &st, &sm),
        Some(GUESSED_SENSITIVE)
    );
    // A Public guess still passes; so does a Quasi one (by its name).
    let st = stats(&c, "t", "w", ColType::Text).unwrap();
    let sm = sample(&c, "t", "w").unwrap();
    assert_eq!(guess("w", ColType::Text, &st, &sm).class, Public);
    assert_eq!(public_refusal("w", ColType::Text, &st, &sm), None);
    assert_eq!(guess("city", ColType::Text, &st, &sm).class, Quasi);
    assert_eq!(public_refusal("city", ColType::Text, &st, &sm), None);
    // Both messages say why, and that an override comes later.
    for m in [GUESSED_SENSITIVE, GUESSED_IDENTIFIER] {
        assert!(
            m.starts_with("was guessed ") && m.contains("override"),
            "{m}"
        );
    }
}

/// Red-team regression: `col_7` holds customers' first names (a greeting
/// field), common enough to clear k = 10. No identifier check matches a
/// bare first name, so it is guessed Sensitive (unknown) and refused,
/// before any k-floor list is made.
#[test]
fn col_7_of_first_names_is_never_public() {
    const NAMES: [&str; 20] = [
        "Anna", "Mette", "Lars", "Jens", "Hanne", "Søren", "Kirsten", "Peter", "Birgitte", "Niels",
        "Susanne", "Henrik", "Lene", "Michael", "Inge", "Thomas", "Marianne", "Rasmus", "Karen",
        "Ole",
    ];
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch("CREATE TABLE customers (_rowid INTEGER PRIMARY KEY, col_7 TEXT)")
        .unwrap();
    for i in 0..400 {
        c.execute(
            "INSERT INTO customers (col_7) VALUES (?1)",
            [NAMES[i % NAMES.len()]],
        )
        .unwrap();
    }
    let st = stats(&c, "customers", "col_7", ColType::Text).unwrap();
    let sm = sample(&c, "customers", "col_7").unwrap();
    let g = guess("col_7", ColType::Text, &st, &sm);
    assert!(matches!(g.class, Sensitive | Identifier), "{g:?}");
    assert!(
        public_refusal("col_7", ColType::Text, &st, &sm).is_some(),
        "col_7 of first names must be refused"
    );
}
