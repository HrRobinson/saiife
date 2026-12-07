//! Plan 45 Task 3: the executor, caps, list cap, existence check (R45-6,
//! R45-7) and self-checks.

mod common;

use common::*;
use saiife_shield::calc::{run, CalcFailure, Caps, CellValue};
use saiife_shield::plan::SelfCheck;
use saiife_shield::schema::{Bound, Decimal, Param, ParamType};
use saiife_shield::sql::validate;
use saiife_shield::sql::{validate_check, ErrorClass, ValidatedCheck};

const BALANCE: &str = "SELECT SUM(i.amount) AS owed, c.credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";
const J: &str = "FROM invoices i JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1";

fn caps() -> Caps {
    Caps::default()
}

fn fail(r: Result<saiife_shield::calc::ResultSet, CalcFailure>) -> CalcFailure {
    match r {
        Ok(rs) => panic!("expected a refusal, got {rs:?}"),
        Err(f) => f,
    }
}

#[test]
fn runs_balance() {
    let mut db = fixture();
    let ps = vec![entity(1)];
    let val = v(BALANCE, &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.columns.len(), 2);
    assert_eq!(rs.rows.len(), 1);
    let expect: f64 = {
        let mut st = db
            .prepare("SELECT amount FROM invoices WHERE customer_id = 1 AND status = 'open'")
            .unwrap();
        st.query_map([], |r| r.get::<_, f64>(0))
            .unwrap()
            .map(|x| x.unwrap())
            .sum()
    };
    assert_eq!(rs.rows[0][0], CellValue::Real(expect));
    assert_eq!(rs.rows[0][0], CellValue::Real(600.0));
    assert_eq!(rs.rows[0][1], CellValue::Real(5000.0));
    assert!(!rs.truncated);
    assert_eq!(rs.total_rows, None);
    assert_eq!(rs.row_band, "<100");
}

#[test]
fn list_cap_and_total() {
    let mut db = fixture();
    let ps = vec![entity(7)];
    let val = v(&format!("SELECT i.status, i.amount {J}"), &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows.len(), 100);
    assert!(rs.truncated);
    assert_eq!(rs.total_rows, Some(250));
    assert_eq!(rs.row_band, saiife_shield::schema::rows_band(250));
    // A small list is not truncated.
    let ps = vec![entity(1)];
    let val = v(&format!("SELECT i.status, i.amount {J}"), &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows.len(), 4);
    assert!(!rs.truncated);
}

#[test]
fn empty_sum_for_key_refuses() {
    let mut db = fixture();
    // customer 3 exists but has no invoices; a key that is not there at all.
    for key in [3, 999] {
        let ps = vec![entity(key)];
        let f = fail(run(&mut db, &v(BALANCE, &ps), &[], &ps, &caps()));
        assert_eq!(
            f,
            CalcFailure {
                class: ErrorClass::CheckFailed,
                empty_for: Some("p1".into())
            }
        );
    }
}

#[test]
fn existence_check_refuses_crafted_method() {
    let mut db = fixture();
    let ps = vec![entity(3)];
    // Refused by the existence check (check_failed + empty_for), not by the
    // empty-result rule (empty_result): the method never ran.
    let f = fail(run(&mut db, &v(BALANCE, &ps), &[], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::CheckFailed);
    assert_eq!(f.empty_for.as_deref(), Some("p1"));
    // The same shape as a COUNT-only method is a computed 0.
    let val = v(&format!("SELECT COUNT(*) AS n {J}"), &ps);
    assert!(val.count_only);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Int(0)]]);
}

#[test]
fn count_zero_allowed() {
    let mut db = fixture();
    let ps = vec![entity(1)];
    // Existing key with linked rows, but a filter that matches none: COUNT 0.
    let val = v(
        &format!("SELECT COUNT(*) AS n {J} AND i.issued > '2030-01-01'"),
        &ps,
    );
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Int(0)]]);
    // An absent key still refuses even for a COUNT.
    let ps = vec![entity(999)];
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::CheckFailed);
    assert_eq!(f.empty_for.as_deref(), Some("p1"));
}

#[test]
fn empty_result_is_distinct_from_empty_for_key() {
    let mut db = fixture();
    let ps = vec![entity(1)];
    // The key and its invoices exist, but the pinned HAVING filters all.
    let val = v(
        &format!("SELECT SUM(i.amount) AS s {J} HAVING COUNT(*) > 100"),
        &ps,
    );
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::EmptyResult);
    assert_eq!(f.empty_for.as_deref(), Some("p1"));
    // All-NULL nullable aggregate: no row matches the status filter.
    let val = v(
        &format!("SELECT SUM(i.amount) AS s {J} AND i.issued > '2030-01-01'"),
        &ps,
    );
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::EmptyResult);
    // Without an entity param zero rows is a normal empty result.
    let val = v("SELECT i.status, COUNT(*) AS n FROM invoices i WHERE i.issued > '2030-01-01' GROUP BY i.status", &[]);
    let rs = run(&mut db, &val, &[], &[], &caps()).unwrap();
    assert!(rs.rows.is_empty());
}

#[test]
fn param_bound_to_two_keys_is_runtime_error() {
    let mut db = fixture();
    let val = v(BALANCE, &[entity(1)]);
    let mut p = entity(1);
    p.bound = Some(Bound::Keys(vec![1, 2]));
    let ps = vec![p];
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::RuntimeError);
    assert_eq!(f.empty_for, None);
    // Unbound is the same.
    let mut p = entity(1);
    p.bound = None;
    let ps = vec![p];
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::RuntimeError);
}

#[test]
fn binds_param_kinds() {
    let mut db = fixture();
    let amount = Param {
        name: "p2".into(),
        ty: ParamType::Amount,
        bound: Some(Bound::Amount(Decimal::parse_plain("150.50").unwrap())),
        display: "150.50".into(),
        role: None,
    };
    let ps = vec![entity(1), amount];
    let val = v(&format!("SELECT COUNT(*) AS n {J} AND i.amount > :p2"), &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Int(2)]]);
    let range = Param {
        name: "p3".into(),
        ty: ParamType::DateRange,
        bound: Some(Bound::DateRange("2026-02-01".into(), "2026-03-06".into())),
        display: "range".into(),
        role: None,
    };
    let ps = vec![entity(1), range];
    let val = v(
        &format!("SELECT COUNT(*) AS n {J} AND i.issued >= :p3_from AND i.issued < :p3_to"),
        &ps,
    );
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Int(2)]]);
}

fn big() -> rusqlite::Connection {
    let db = fixture();
    heavy(&db, 200_000);
    db
}

// R45-13: grouped by the FK without outputting it (an Identifier column).
const HEAVY: &str = "SELECT SUM(i.amount) AS s FROM invoices i \
    GROUP BY i.customer_id ORDER BY s DESC";

#[test]
fn time_cap() {
    let mut db = big();
    let val = v(HEAVY, &[]);
    let c = Caps {
        wall_ms: 1,
        ..Caps::default()
    };
    let f = fail(run(&mut db, &val, &[], &[], &c));
    assert_eq!(f.class, ErrorClass::TimeCap);
    assert_eq!(f.empty_for, None);
}

#[test]
fn step_cap() {
    let mut db = big();
    let val = v(HEAVY, &[]);
    let c = Caps {
        steps: 1000,
        ..Caps::default()
    };
    let f = fail(run(&mut db, &val, &[], &[], &c));
    assert_eq!(f.class, ErrorClass::StepCap);
    // The connection is usable again afterwards with sane caps.
    let rs = run(&mut db, &val, &[], &[], &caps()).unwrap();
    assert!(rs.truncated);
}

#[test]
fn checks_run() {
    let mut db = fixture();
    let ps = vec![entity(1)];
    let val = v(
        &format!("SELECT i.status, i.amount {J} AND i.status = 'open'"),
        &ps,
    );
    let sch = schema();
    let rows = |min, max| {
        validate_check(&SelfCheck::RowsBetween { min, max }, &sch, &public(), &ps).unwrap()
    };
    // 3 open invoices: 1..=1 fails, 3..=3 passes.
    let f = fail(run(&mut db, &val, &[rows(1, 1)], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::CheckFailed);
    assert_eq!(f.empty_for, None);
    run(&mut db, &val, &[rows(3, 3)], &ps, &caps()).unwrap();
    // Equal over two scalar sums.
    let eq = |a: &str, b: &str| -> ValidatedCheck {
        validate_check(
            &SelfCheck::Equal {
                a: a.into(),
                b: b.into(),
            },
            &sch,
            &public(),
            &ps,
        )
        .unwrap()
    };
    let a = format!("SELECT SUM(i.amount) AS s {J} AND i.status = 'open'");
    let same = format!("SELECT SUM(i.amount) AS t {J} AND i.status = 'open'");
    run(&mut db, &val, &[eq(&a, &same)], &ps, &caps()).unwrap();
    let other = format!("SELECT SUM(i.amount) AS t {J} AND i.status = 'paid'");
    let f = fail(run(&mut db, &val, &[eq(&a, &other)], &ps, &caps()));
    assert_eq!(f.class, ErrorClass::CheckFailed);
}

#[test]
fn read_only() {
    let dir = std::env::temp_dir().join(format!("p45-t3-ro-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("snap.db");
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(DDL).unwrap();
        db.execute_batch("INSERT INTO invoices VALUES (1,1,5,'open','2026-01-01',0);")
            .unwrap();
    }
    let mut ro = saiife_shield::snapshot::open_ro(&path).unwrap();
    let val = v(HEAVY, &[]);
    run(&mut ro, &val, &[], &[], &caps()).unwrap();
    assert!(ro.execute_batch("CREATE TABLE x(a)").is_err());
    assert!(ro
        .execute_batch("INSERT INTO invoices VALUES (9,1,5,'open','2026-01-01',0)")
        .is_err());
    // query_only also guards a writable connection after the executor ran.
    let mut rw = fixture();
    run(&mut rw, &val, &[], &[], &caps()).unwrap();
    assert!(rw.execute_batch("CREATE TABLE x(a)").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn serde_round_trip() {
    let f = CalcFailure {
        class: ErrorClass::EmptyResult,
        empty_for: Some("p1".into()),
    };
    let j = serde_json::to_string(&f).unwrap();
    assert_eq!(serde_json::from_str::<CalcFailure>(&j).unwrap(), f);
    let c = Caps::default();
    assert_eq!(
        (c.wall_ms, c.steps, c.heap_bytes, c.list_cap),
        (10_000, 2_000_000_000, 512 * 1024 * 1024, 100)
    );
    let cell = vec![
        CellValue::Null,
        CellValue::Int(1),
        CellValue::Real(1.5),
        CellValue::Text("a".into()),
    ];
    let j = serde_json::to_string(&cell).unwrap();
    assert_eq!(serde_json::from_str::<Vec<CellValue>>(&j).unwrap(), cell);
}

#[test]
fn placeholders_bind_by_exact_name() {
    let mut db = fixture();
    // The method uses only `:p10`; the executor's list also holds `p1`.
    let sql = "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id WHERE c.id = :p10";
    let draft = vec![entity_named("p10", 2)];
    let val = v(sql, &draft);
    let ps = vec![entity_named("p1", 1), entity_named("p10", 2)];
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    // Customer 2 has one invoice, customer 1 four: it bound p10, not p1.
    assert_eq!(rs.rows, vec![vec![CellValue::Int(1)]]);
    // The existence check is on p10's key: an absent p10 refuses with p10
    // named, whatever p1 holds.
    let ps = vec![entity_named("p1", 1), entity_named("p10", 999)];
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!(f.empty_for.as_deref(), Some("p10"));
    // `:p1x` and an unknown placeholder never bind; `:p1_to` on a non-range
    // parameter neither (executor).
    for bad in [":p1x", ":p9", ":p1_to", ":p1_from", ":zz"] {
        let sql = format!("SELECT COUNT(*) AS n FROM invoices i WHERE i.customer_id = {bad}");
        let mut val = v("SELECT COUNT(*) AS n FROM invoices i", &[]);
        val.sql = sql;
        let ps = vec![entity_named("p1", 1)];
        let f = fail(run(&mut db, &val, &[], &ps, &caps()));
        assert_eq!(f.class, ErrorClass::RuntimeError, "{bad}");
    }
}

#[test]
fn validator_refuses_inexact_placeholders() {
    let ps = vec![entity_named("p1", 1), entity_named("p10", 2)];
    for bad in [":p1x", ":p9", ":p1_to", ":p1_from", ":p10_to"] {
        let sql = format!(
            "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id \
             WHERE c.id = :p1 AND c.id = {bad}"
        );
        let e = validate(&sql, &schema(), &public(), &ps).unwrap_err();
        assert_eq!(e.class, ErrorClass::ParamMisuse, "{bad}");
    }
    // A bound entity param the method does not use is refused.
    let sql = "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id WHERE c.id = :p10";
    let e = validate(sql, &schema(), &public(), &ps).unwrap_err();
    assert_eq!(e.class, ErrorClass::ParamMisuse);
    // More than ten params resolve exactly.
    let many: Vec<Param> = (1..=12)
        .map(|n| entity_named(&format!("p{n}"), n))
        .collect();
    let sql = "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id WHERE c.id = :p12";
    let only = vec![many[11].clone()];
    assert!(validate(sql, &schema(), &public(), &only).is_ok());
}

#[test]
fn equal_is_strict() {
    let mut db = fixture();
    let sch = schema();
    let mut eqchk = |key: i64| {
        let ps = vec![entity(key)];
        let a = format!("SELECT SUM(i.amount) AS s {J} AND i.status = 'open'");
        let b = format!("SELECT SUM(i.amount) AS t {J} AND i.status = 'paid'");
        let c = validate_check(&SelfCheck::Equal { a, b }, &sch, &public(), &ps).unwrap();
        let val = v(&format!("SELECT COUNT(*) AS n {J}"), &ps);
        run(&mut db, &val, &[c], &ps, &caps())
    };
    // A real cent at 1e7 is a difference.
    assert_eq!(fail(eqchk(8)).class, ErrorClass::CheckFailed);
    // 0.1 + 0.2 equals 0.3.
    eqchk(9).unwrap();
}

#[test]
fn zero_caps_refused() {
    let mut db = fixture();
    let val = v(HEAVY, &[]);
    for c in [
        Caps {
            list_cap: 0,
            ..Caps::default()
        },
        Caps {
            wall_ms: 0,
            ..Caps::default()
        },
        Caps {
            steps: 0,
            ..Caps::default()
        },
        Caps {
            heap_bytes: 0,
            ..Caps::default()
        },
        Caps {
            heap_bytes: -5,
            ..Caps::default()
        },
    ] {
        assert_eq!(
            fail(run(&mut db, &val, &[], &[], &c)).class,
            ErrorClass::RuntimeError
        );
    }
}

#[test]
fn computed_outputs_need_an_alias() {
    for sql in [
        "SELECT SUM(i.amount) FROM invoices i",
        "SELECT i.status, COUNT(*) FROM invoices i GROUP BY i.status",
    ] {
        let e = validate(sql, &schema(), &public(), &[]).unwrap_err();
        assert_eq!(e.class, ErrorClass::ConstructNotAllowed, "{sql}");
    }
    assert!(validate(
        "SELECT SUM(i.amount) AS s FROM invoices i",
        &schema(),
        &public(),
        &[]
    )
    .is_ok());
}

/// orders(id INTEGER key, qty INTEGER, units INTEGER): whole-number amounts,
/// as real datasets often keep them (kroner, øre).
fn int_schema() -> saiife_shield::schema::Schema {
    use saiife_shield::schema::{ColType, ColumnClass, ColumnInfo, Schema, TableInfo};
    let col = |name: &str, ty: ColType| ColumnInfo {
        name: name.into(),
        ty,
        class: ColumnClass::Sensitive,
        alias: None,
    };
    Schema {
        dataset: "crm".parse().unwrap(),
        tables: vec![TableInfo {
            name: "orders".into(),
            alias: None,
            rows: 3,
            columns: vec![
                col("id", ColType::Integer),
                col("qty", ColType::Integer),
                col("units", ColType::Integer),
            ],
        }],
        entities: vec![],
        joins: vec![],
        row_keys: vec![],
    }
}

#[test]
fn integer_division_is_real() {
    // Plan 45 final review I1: SQLite divides two INTEGERs as integers;
    // the rendered SQL makes every `/` a real division.
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE orders(id INTEGER, qty INTEGER, units INTEGER);\
         INSERT INTO orders VALUES (1, 1, 10), (2, 2, 10), (3, 4, 10);",
    )
    .unwrap();
    let sch = int_schema();
    let one = |db: &mut rusqlite::Connection, sql: &str| -> CellValue {
        let val = validate(sql, &sch, &[], &[]).unwrap();
        let rs = run(db, &val, &[], &[], &caps()).unwrap();
        assert_eq!(rs.rows.len(), 1, "{sql}");
        rs.rows[0][0].clone()
    };
    // The mean of 1, 2, 4 is 7 / 3, not 2.
    let m = one(&mut db, "SELECT SUM(o.qty) / COUNT(*) AS m FROM orders o");
    assert_eq!(m, CellValue::Real(7.0 / 3.0));
    // A share below 1 is not 0.
    let r = one(
        &mut db,
        "SELECT SUM(o.qty) / SUM(o.units) AS r FROM orders o",
    );
    assert_eq!(r, CellValue::Real(7.0 / 30.0));
    let r = one(
        &mut db,
        "SELECT COUNT(DISTINCT o.qty) / SUM(o.units) AS r FROM orders o",
    );
    assert_eq!(r, CellValue::Real(0.1));
    // Integer arithmetic other than `/` stays exact.
    let d = one(
        &mut db,
        "SELECT SUM(o.units) - SUM(o.qty) AS d FROM orders o",
    );
    assert_eq!(d, CellValue::Int(23));
}

// ------------------------------------------- plan 49 T7: row counts (R49-4) ----

use saiife_shield::calc::{tie_note, TIE_NOTE_DA, TIE_NOTE_EN};
use saiife_shield::schema::{Lang, ParamRole};

fn rc(n: i64) -> Param {
    Param {
        name: "p1".into(),
        ty: ParamType::Integer,
        bound: Some(Bound::Integer(n)),
        display: n.to_string(),
        role: Some(ParamRole::RowCount),
    }
}

/// 7 invoices over 25, with distinct amounts (1e7+0.01 … 50).
const DISTINCT_DESC: &str =
    "SELECT i.status, i.amount FROM invoices i WHERE i.amount > 25 ORDER BY i.amount DESC";
/// 257 invoices over 5; the 250 of customer 7 are 10 each (the lowest).
const TIES_ASC: &str =
    "SELECT i.status, i.amount FROM invoices i WHERE i.amount > 5 ORDER BY i.amount";

#[test]
fn n_plus_one_hidden() {
    let mut db = fixture();
    let ps = vec![rc(5)];
    let val = v(&format!("{DISTINCT_DESC} LIMIT :p1"), &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows.len(), 5);
    assert!(!rs.truncated);
    assert_eq!(rs.total_rows.unwrap_or(rs.rows.len() as u64), 5);
    assert_eq!(rs.rows[4][1], CellValue::Real(100.0));
    assert_eq!(rs.tie_at_cut, None);
    // Fewer rows than N: all of them, no tie.
    let ps = vec![rc(20)];
    let val = v(&format!("{DISTINCT_DESC} LIMIT :p1"), &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows.len(), 7);
    assert_eq!(rs.tie_at_cut, None);
    // N above the cap: the cap note counts N, never N + 1.
    let ps = vec![rc(250)];
    let val = v(&format!("{TIES_ASC} LIMIT :p1"), &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows.len(), 100);
    assert!(rs.truncated);
    assert_eq!(rs.total_rows, Some(250));
    assert_eq!(rs.row_band, saiife_shield::schema::rows_band(250));
    assert_eq!(rs.tie_at_cut, None);
}

#[test]
fn limit_over_cap_notes() {
    let mut db = fixture();
    let ps = vec![rc(250)];
    let val = v(&format!("{TIES_ASC} LIMIT :p1"), &ps);
    let small = Caps {
        list_cap: 100,
        ..caps()
    };
    let rs = run(&mut db, &val, &[], &ps, &small).unwrap();
    assert_eq!((rs.rows.len(), rs.total_rows), (100, Some(250)));
    // A literal above the cap too.
    let val = v(&format!("{TIES_ASC} LIMIT 120"), &[]);
    let rs = run(&mut db, &val, &[], &[], &small).unwrap();
    assert_eq!((rs.rows.len(), rs.total_rows), (100, Some(120)));
}

#[test]
fn tie_at_cut_detected() {
    let mut db = fixture();
    let ps = vec![rc(5)];
    let val = v(&format!("{TIES_ASC} LIMIT :p1"), &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows.len(), 5);
    assert_eq!(rs.tie_at_cut, Some(5));
    assert_eq!(
        tie_note(&rs, Lang::En).as_deref(),
        Some("(the next row ties with row 5; the method's order cut the list here)")
    );
    assert_eq!(
        tie_note(&rs, Lang::Da).as_deref(),
        Some("(næste række står lige med række 5; metodens rækkefølge skar listen her)")
    );
    assert!(TIE_NOTE_EN.contains("<n>") && TIE_NOTE_DA.contains("<n>"));
    // The literal form is checked the same way.
    let val = v(&format!("{TIES_ASC} LIMIT 5"), &[]);
    let rs = run(&mut db, &val, &[], &[], &caps()).unwrap();
    assert_eq!(rs.tie_at_cut, Some(5));
    // No tie.
    let val = v(&format!("{DISTINCT_DESC} LIMIT 5"), &[]);
    let rs = run(&mut db, &val, &[], &[], &caps()).unwrap();
    assert_eq!(rs.tie_at_cut, None);
    assert_eq!(tie_note(&rs, Lang::En), None);
    // The cap cuts inside the tens (rows 100 and 101 equal), not the
    // method's LIMIT: the cap note, no tie note.
    let val = v(&format!("{TIES_ASC} LIMIT 250"), &[]);
    let rs = run(&mut db, &val, &[], &[], &caps()).unwrap();
    assert!(rs.truncated);
    assert_eq!(rs.tie_at_cut, None);
}

#[test]
fn bad_row_count_at_run_time() {
    let mut db = fixture();
    let ps = vec![rc(5)];
    let val = v(&format!("{DISTINCT_DESC} LIMIT :p1"), &ps);
    let f = fail(run(&mut db, &val, &[], &[rc(0)], &caps()));
    assert_eq!(f.class, ErrorClass::ParamType);
}

// ------------------- plan 50 T4: sub-queries in the calculator (R50-1..4) ----

use saiife_shield::dataset::snapshot_index_columns;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// The test's own plain-SQL reference count.
fn reference(db: &rusqlite::Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap()
}

/// The single COUNT cell of a result.
fn n_of(rs: &saiife_shield::calc::ResultSet) -> i64 {
    match rs.rows.as_slice() {
        [row] => match row.as_slice() {
            [CellValue::Int(n)] => *n,
            other => panic!("not one integer: {other:?}"),
        },
        other => panic!("not one row: {other:?}"),
    }
}

fn count_of(db: &mut rusqlite::Connection, sql: &str, ps: &[Param]) -> i64 {
    let val = v(sql, ps);
    n_of(&run(db, &val, &[], ps, &caps()).unwrap())
}

fn date_range(name: &str, from: &str, to: &str) -> Param {
    Param {
        name: name.into(),
        ty: ParamType::DateRange,
        bound: Some(Bound::DateRange(from.into(), to.into())),
        display: "range".into(),
        role: None,
    }
}

const NE_INV: &str = "SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
    (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
const LEFT_INV: &str = "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
    ON i.customer_id = c.id WHERE i.customer_id IS NULL";
const EX_INV: &str = "SELECT COUNT(*) AS n FROM customers c WHERE EXISTS \
    (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
const EX_PARENT: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE EXISTS \
    (SELECT 1 FROM customers c WHERE c.id = i.customer_id)";
const REF_NE: &str = "SELECT COUNT(*) FROM customers WHERE id NOT IN \
    (SELECT customer_id FROM invoices WHERE customer_id IS NOT NULL)";
const REF_EX: &str = "SELECT COUNT(*) FROM customers WHERE id IN \
    (SELECT customer_id FROM invoices WHERE customer_id IS NOT NULL)";
const REF_PARENT: &str = "SELECT COUNT(*) FROM invoices WHERE customer_id IN \
    (SELECT id FROM customers)";

#[test]
fn antijoin_counts_match_reference() {
    let mut db = fixture();
    add_orphan_invoice(&db);
    let ne = reference(&db, REF_NE);
    let ex = reference(&db, REF_EX);
    // Customer 3 has no invoices (6 customers in all).
    assert_eq!((ne, ex), (1, 5));
    assert_eq!(count_of(&mut db, NE_INV, &[]), ne);
    assert_eq!(count_of(&mut db, LEFT_INV, &[]), ne);
    assert_eq!(count_of(&mut db, EX_INV, &[]), ex);
    assert_eq!(
        count_of(&mut db, EX_PARENT, &[]),
        reference(&db, REF_PARENT)
    );
    // With an inner filter: customers with no open invoice.
    let ne_open = "SELECT COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
        (SELECT 1 FROM invoices i WHERE i.customer_id = c.id AND i.status = 'open')";
    let r = reference(
        &db,
        "SELECT COUNT(*) FROM customers WHERE id NOT IN (SELECT customer_id FROM invoices \
         WHERE customer_id IS NOT NULL AND status = 'open')",
    );
    assert_eq!(count_of(&mut db, ne_open, &[]), r);
}

#[test]
fn scalar_compare_matches_reference() {
    let mut db = fixture();
    add_orphan_invoice(&db);
    let amounts: Vec<f64> = {
        let mut st = db.prepare("SELECT amount FROM invoices").unwrap();
        st.query_map([], |r| r.get::<_, f64>(0))
            .unwrap()
            .map(|x| x.unwrap())
            .collect()
    };
    let avg = amounts.iter().sum::<f64>() / amounts.len() as f64;
    let above = amounts.iter().filter(|a| **a > avg).count() as i64;
    assert!(above > 0 && above < amounts.len() as i64);
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE \
        i.amount > (SELECT AVG(k.amount) FROM invoices k)";
    assert_eq!(count_of(&mut db, sql, &[]), above);
}

const AVG_2099: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > \
    (SELECT AVG(k.amount) FROM invoices k WHERE k.issued >= :p2_from AND k.issued < :p2_to)";

#[test]
fn empty_scalar_refuses() {
    let mut db = fixture();
    let ps = vec![date_range("p2", "2099-01-01", "2100-01-01")];
    let val = v(AVG_2099, &ps);
    assert_eq!(val.scalars.len(), 1);
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!(
        f,
        CalcFailure {
            class: ErrorClass::EmptyResult,
            empty_for: None
        }
    );
    // The same range over rows that exist runs.
    let ps = vec![date_range("p2", "2026-01-01", "2026-03-01")];
    let val = v(AVG_2099, &ps);
    // AVG(100, 200) = 150: the invoices above it.
    let r = reference(&db, "SELECT COUNT(*) FROM invoices WHERE amount > 150");
    assert_eq!(n_of(&run(&mut db, &val, &[], &ps, &caps()).unwrap()), r);
    // A COUNT(*) scalar over no rows is 0, not NULL: it runs and compares
    // with 0.
    let ps = vec![date_range("p2", "2099-01-01", "2100-01-01")];
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > \
        (SELECT COUNT(*) FROM invoices k WHERE k.issued >= :p2_from AND k.issued < :p2_to)";
    let r = reference(&db, "SELECT COUNT(*) FROM invoices WHERE amount > 0");
    assert_eq!(count_of(&mut db, sql, &ps), r);
    // In HAVING too: a NULL scalar refuses, whatever the groups.
    let sql = "SELECT i.status, COUNT(*) AS n FROM invoices i GROUP BY i.status \
        HAVING SUM(i.amount) > (SELECT AVG(k.amount) FROM invoices k \
        WHERE k.issued >= :p2_from AND k.issued < :p2_to)";
    let val = v(sql, &ps);
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!((f.class, f.empty_for), (ErrorClass::EmptyResult, None));
}

/// Carried from the T3 review: a scalar over a CTE carries the method's
/// whole `WITH`, so the guard binds a parameter that only another CTE uses.
#[test]
fn scalar_over_cte_binds_other_ctes_params() {
    let mut db = fixture();
    let sql = "WITH a AS (SELECT i.customer_id AS cid, SUM(i.amount) AS total \
        FROM invoices i WHERE i.issued >= :p2_from AND i.issued < :p2_to \
        GROUP BY i.customer_id), \
        t AS (SELECT k.customer_id AS cid, SUM(k.amount) AS total FROM invoices k \
        GROUP BY k.customer_id) \
        SELECT COUNT(*) AS n FROM a WHERE a.total > (SELECT AVG(u.total) FROM t u)";
    let ps = vec![date_range("p2", "2026-01-01", "2026-04-01")];
    let val = v(sql, &ps);
    assert_eq!(val.scalars.len(), 1);
    let s = &val.scalars[0].sql;
    assert!(s.starts_with("WITH") && s.contains(":p2_from"), "{s}");
    let r = reference(
        &db,
        "SELECT COUNT(*) FROM (SELECT customer_id, SUM(amount) AS total FROM invoices \
         WHERE issued >= '2026-01-01' AND issued < '2026-04-01' GROUP BY customer_id) \
         WHERE total > (SELECT AVG(total) FROM (SELECT SUM(amount) AS total FROM invoices \
         GROUP BY customer_id))",
    );
    assert_eq!(n_of(&run(&mut db, &val, &[], &ps, &caps()).unwrap()), r);
}

#[test]
fn guard_runs_under_caps() {
    let mut db = fixture();
    heavy(&db, 200_000);
    // S: the VM steps of one scan for the scalar.
    let ops = Arc::new(AtomicU64::new(0));
    let o = Arc::clone(&ops);
    db.progress_handler(
        1,
        Some(move || {
            o.fetch_add(1, Ordering::Relaxed);
            false
        }),
    )
    .unwrap();
    let avg: Option<f64> = db
        .query_row("SELECT AVG(k.amount) FROM invoices k", [], |r| r.get(0))
        .unwrap();
    assert!(avg.is_some());
    db.progress_handler(0, None::<fn() -> bool>).unwrap();
    let s = ops.load(Ordering::Relaxed);
    assert!(s > 100_000, "{s}");
    let sql = "SELECT COUNT(*) AS n FROM customers c WHERE \
        c.credit_limit > (SELECT AVG(k.amount) FROM invoices k)";
    let val = v(sql, &[]);
    // With room for two scans it runs.
    let roomy = Caps {
        steps: 3 * s,
        ..caps()
    };
    run(&mut db, &val, &[], &[], &roomy).unwrap();
    // The guard and SQLite's own run each scan once: 1.5 × S trips the
    // one shared budget.
    let tight = Caps {
        steps: s * 3 / 2,
        ..caps()
    };
    let f = fail(run(&mut db, &val, &[], &[], &tight));
    assert_eq!((f.class, f.empty_for), (ErrorClass::StepCap, None));
}

#[test]
fn null_fk_rows_belong_to_no_one() {
    let mut plain = fixture();
    let mut db = fixture();
    add_orphan_invoice(&db);
    for (sql, refsql) in [
        (NE_INV, REF_NE),
        (LEFT_INV, REF_NE),
        (EX_INV, REF_EX),
        (EX_PARENT, REF_PARENT),
    ] {
        let with = count_of(&mut db, sql, &[]);
        assert_eq!(with, reference(&db, refsql), "{sql}");
        assert_eq!(with, count_of(&mut plain, sql, &[]), "{sql}");
    }
    // The orphan is an invoice all the same.
    assert_eq!(
        count_of(&mut db, "SELECT COUNT(*) AS n FROM invoices i", &[]),
        count_of(&mut plain, "SELECT COUNT(*) AS n FROM invoices i", &[]) + 1
    );
}

#[test]
fn antijoin_uses_fk_index() {
    let db = fixture();
    add_orphan_invoice(&db);
    let mut sch = schema();
    sch.joins = sch.conventional_joins();
    for (i, (t, c)) in snapshot_index_columns(&sch).iter().enumerate() {
        db.execute_batch(&format!("CREATE INDEX \"ix{i}\" ON \"{t}\"(\"{c}\")"))
            .unwrap();
    }
    for (sql, r_alias) in [(NE_INV, "i"), (EX_PARENT, "c"), (LEFT_INV, "i")] {
        let val = validate(sql, &sch, &public(), &[]).unwrap();
        let mut st = db
            .prepare(&format!("EXPLAIN QUERY PLAN {}", val.sql))
            .unwrap();
        let lines: Vec<String> = st
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(|x| x.unwrap())
            .collect();
        let r_line = lines
            .iter()
            .find(|l| {
                let mut w = l.split_whitespace();
                // The validator renders alias `x` as `_p_x`.
                matches!(w.next(), Some("SEARCH" | "SCAN"))
                    && w.next() == Some(format!("_p_{r_alias}").as_str())
            })
            .unwrap_or_else(|| panic!("{sql}: no line for {r_alias}: {lines:?}"));
        assert!(r_line.starts_with("SEARCH "), "{sql}: {lines:?}");
        assert!(
            r_line.contains("USING INDEX") || r_line.contains("USING COVERING INDEX"),
            "{sql}: {lines:?}"
        );
        assert!(!r_line.contains("SCAN"), "{sql}: {lines:?}");
    }
}

#[test]
fn pinned_entity_without_children_answers() {
    let mut db = fixture();
    add_orphan_invoice(&db);
    let sql = "SELECT COUNT(*) AS n FROM customers c WHERE c.id = :p1 AND NOT EXISTS \
        (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
    let ps = vec![entity(3)];
    assert_eq!(count_of(&mut db, sql, &ps), 1);
    // Customer 1 has invoices: a computed 0.
    let ps = vec![entity(1)];
    assert_eq!(count_of(&mut db, sql, &ps), 0);
    // A key that does not exist: empty_for_key.
    let ps = vec![entity(999)];
    let f = fail(run(&mut db, &v(sql, &ps), &[], &ps, &caps()));
    assert_eq!(
        f,
        CalcFailure {
            class: ErrorClass::CheckFailed,
            empty_for: Some("p1".into())
        }
    );
}

// ---- plan 50 Task 8: a ratio of two scalar sub-queries ----

const PAID_SHARE: &str = "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.status = 'paid') / \
    (SELECT COUNT(*) FROM invoices k) AS share";

/// The one REAL cell of a one-row result.
fn real_of(rs: &saiife_shield::calc::ResultSet) -> f64 {
    match rs.rows.as_slice() {
        [row] => match row.as_slice() {
            [CellValue::Real(x)] => *x,
            other => panic!("not one real: {other:?}"),
        },
        other => panic!("not one row: {other:?}"),
    }
}

#[test]
fn scalar_ratio_guarded() {
    let mut db = fixture();
    // A real division (F-b), equal to the plain-SQL reference.
    let val = v(PAID_SHARE, &[]);
    assert_eq!(val.scalars.len(), 2);
    let got = real_of(&run(&mut db, &val, &[], &[], &caps()).unwrap());
    let want: f64 = db
        .query_row(
            "SELECT 1.0 * (SELECT COUNT(*) FROM invoices WHERE status = 'paid') / \
             (SELECT COUNT(*) FROM invoices)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(got > 0.0 && got < 1.0, "{got}");
    assert_eq!(got, want);

    // A SUM divisor over no rows is NULL: the guard refuses before the
    // method runs (R9), never a NULL or 0 answer.
    let sql = "SELECT (SELECT SUM(k.amount) FROM invoices k WHERE k.status = 'paid') / \
        (SELECT SUM(k.amount) FROM invoices k WHERE k.issued >= :p2_from \
        AND k.issued < :p2_to) AS share";
    let ps = vec![date_range("p2", "2099-01-01", "2100-01-01")];
    let val = v(sql, &ps);
    assert_eq!(val.scalars.len(), 2);
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!((f.class, f.empty_for), (ErrorClass::EmptyResult, None));
    // A NULL dividend refuses the same way.
    let sql = "SELECT (SELECT SUM(k.amount) FROM invoices k WHERE k.issued >= :p2_from \
        AND k.issued < :p2_to) / (SELECT SUM(k.amount) FROM invoices k) AS share";
    let val = v(sql, &ps);
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!((f.class, f.empty_for), (ErrorClass::EmptyResult, None));
    // The same range over rows that exist runs.
    let ps = vec![date_range("p2", "2026-01-01", "2026-03-01")];
    let val = v(sql, &ps);
    let got = real_of(&run(&mut db, &val, &[], &ps, &caps()).unwrap());
    assert!(got > 0.0 && got < 1.0, "{got}");

    // A COUNT divisor over no rows is 0, not NULL: the guard passes, SQLite
    // divides by 0 to NULL, and the filler refuses the NULL cell.
    let sql = "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.status = 'paid') / \
        (SELECT COUNT(*) FROM invoices k WHERE k.issued >= :p2_from \
        AND k.issued < :p2_to) AS share";
    let ps = vec![date_range("p2", "2099-01-01", "2100-01-01")];
    let val = v(sql, &ps);
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Null]]);
    let t = saiife_shield::template::parse_template(
        "{ratio_percent(share)} are paid.",
        &rs.columns,
        &ps,
        100,
    )
    .unwrap();
    let e = saiife_shield::template::fill(&t, &rs, &ps, Lang::En).unwrap_err();
    assert_eq!(e.class, ErrorClass::CheckFailed);
}

/// Final review M4: a ratio over a CTE whose numerator reads no CTE rows is
/// the guard's `empty_result`, never a 0 share.
#[test]
fn scalar_ratio_over_cte_guarded() {
    let mut db = fixture();
    let sql = "WITH t AS (SELECT i.issued AS d, i.amount AS a FROM invoices i) \
        SELECT (SELECT SUM(u.a) FROM t u WHERE u.d >= :p2_from AND u.d < :p2_to) / \
        (SELECT SUM(u.a) FROM t u) AS share";
    let ps = vec![date_range("p2", "2099-01-01", "2100-01-01")];
    let val = v(sql, &ps);
    assert_eq!(val.scalars.len(), 2);
    assert!(val.scalars.iter().all(|s| s.sql.starts_with("WITH")));
    let f = fail(run(&mut db, &val, &[], &ps, &caps()));
    assert_eq!((f.class, f.empty_for), (ErrorClass::EmptyResult, None));
    // Over rows that exist it runs.
    let ps = vec![date_range("p2", "2026-01-01", "2026-03-01")];
    let val = v(sql, &ps);
    let got = real_of(&run(&mut db, &val, &[], &ps, &caps()).unwrap());
    assert!(got > 0.0 && got < 1.0, "{got}");
}

/// Plan 51 T3 (D51-3): the existence-backed parent zero.
#[test]
fn parent_zero_answers_zero() {
    let mut db = balance_fixture();
    let sql = "WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
        FROM payments p GROUP BY p.invoice_id) \
        SELECT COALESCE(SUM(i.amount), 0) - COALESCE(SUM(pd.paid), 0) AS owed \
        FROM invoices i JOIN customers c ON c.id = i.customer_id \
        LEFT JOIN pd ON pd.invoice_id = i.id WHERE c.id = :p1 AND i.status = 'open'";
    // Customer 4: has an invoice, none open: a computed 0.
    let ps = vec![entity(4)];
    let val = v(sql, &ps);
    assert!(val.balance.as_ref().unwrap().parent_zero);
    assert!(val.aggregates_nullable.is_empty());
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows.len(), 1);
    assert!(
        matches!(rs.rows[0][0], CellValue::Int(0) | CellValue::Real(0.0)),
        "{:?}",
        rs.rows
    );
    // Customer 3 has no invoices at all: the existence check, never 0.
    let ps = vec![entity(3)];
    let f = fail(run(&mut db, &v(sql, &ps), &[], &ps, &caps()));
    assert_eq!(
        f,
        CalcFailure {
            class: ErrorClass::CheckFailed,
            empty_for: Some("p1".into())
        }
    );
    // Customer 1 still gets the real number (600 - 125).
    let ps = vec![entity(1)];
    let rs = run(&mut db, &v(sql, &ps), &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Real(475.0)]]);
}

// ---- plan 51 T4: the balance NULL guard, index use and caps (R51-4, R51-7) ----

/// The canonical balance method (no parent COALESCE).
const BAL: &str = "WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
    FROM payments p GROUP BY p.invoice_id) \
    SELECT SUM(i.amount) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i \
    JOIN customers c ON c.id = i.customer_id LEFT JOIN pd ON pd.invoice_id = i.id \
    WHERE c.id = :p1 AND i.status = 'open'";
const BAL_UNPINNED: &str = "WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
    FROM payments p GROUP BY p.invoice_id) \
    SELECT SUM(i.amount) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i \
    JOIN customers c ON c.id = i.customer_id LEFT JOIN pd ON pd.invoice_id = i.id \
    WHERE i.status = 'open'";
const BAL_GROUPED: &str = "WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
    FROM payments p GROUP BY p.invoice_id) \
    SELECT c.city, SUM(i.amount) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i \
    JOIN customers c ON c.id = i.customer_id LEFT JOIN pd ON pd.invoice_id = i.id \
    WHERE i.status = 'open' GROUP BY c.city ORDER BY c.city";

fn f64_of(db: &rusqlite::Connection, sql: &str) -> f64 {
    db.query_row(sql, [], |r| r.get::<_, f64>(0)).unwrap()
}

fn cell_f64(c: &CellValue) -> f64 {
    match c {
        CellValue::Int(i) => *i as f64,
        CellValue::Real(r) => *r,
        other => panic!("not a number: {other:?}"),
    }
}

fn check_failed(empty_for: Option<&str>) -> CalcFailure {
    CalcFailure {
        class: ErrorClass::CheckFailed,
        empty_for: empty_for.map(String::from),
    }
}

#[test]
fn balance_matches_reference_with_two_payments() {
    let mut db = balance_fixture();
    let reference = "SELECT SUM(i.amount) - COALESCE((SELECT SUM(p.amount) FROM payments p \
        WHERE p.invoice_id IN (SELECT id FROM invoices WHERE customer_id = 1 AND status = 'open')), 0) \
        FROM invoices i WHERE i.customer_id = 1 AND i.status = 'open'";
    assert_eq!(f64_of(&db, reference), 475.0);
    // The direct join multiplies invoice 1 by its two payments: a different
    // number, so the fixture discriminates.
    let direct = "SELECT SUM(i.amount) - COALESCE(SUM(p.amount), 0) FROM invoices i \
        LEFT JOIN payments p ON p.invoice_id = i.id \
        WHERE i.customer_id = 1 AND i.status = 'open'";
    assert_eq!(f64_of(&db, direct), 575.0);
    let ps = vec![entity(1)];
    let rs = run(&mut db, &v(BAL, &ps), &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Real(475.0)]]);
    let ps = vec![entity(2)];
    let rs = run(&mut db, &v(BAL, &ps), &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Real(70.0)]]);
}

#[test]
fn balance_unpinned_and_grouped() {
    let mut db = balance_fixture();
    let total = "SELECT SUM(i.amount) - COALESCE((SELECT SUM(p.amount) FROM payments p \
        WHERE p.invoice_id IN (SELECT id FROM invoices WHERE status = 'open')), 0) \
        FROM invoices i WHERE i.status = 'open'";
    let rs = run(&mut db, &v(BAL_UNPINNED, &[]), &[], &[], &caps()).unwrap();
    assert!((cell_f64(&rs.rows[0][0]) - f64_of(&db, total)).abs() < 1e-6);
    let rs = run(&mut db, &v(BAL_GROUPED, &[]), &[], &[], &caps()).unwrap();
    let mut st = db
        .prepare(
            "SELECT c.city, SUM(i.amount) - COALESCE(SUM((SELECT SUM(p.amount) FROM payments p \
             WHERE p.invoice_id = i.id)), 0) FROM invoices i JOIN customers c ON c.id = i.customer_id \
             WHERE i.status = 'open' GROUP BY c.city ORDER BY c.city",
        )
        .unwrap();
    let want: Vec<(String, f64)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|x| x.unwrap())
        .collect();
    assert_eq!(rs.rows.len(), want.len());
    for (row, (city, owed)) in rs.rows.iter().zip(&want) {
        assert_eq!(row[0], CellValue::Text(city.clone()));
        assert!((cell_f64(&row[1]) - owed).abs() < 1e-6, "{city}");
    }
}

#[test]
fn no_parent_rows_is_empty_for_key() {
    let mut db = balance_fixture();
    // Customer 3 has no invoices: the existence check.
    let ps = vec![entity(3)];
    let f = fail(run(&mut db, &v(BAL, &ps), &[], &ps, &caps()));
    assert_eq!(f, check_failed(Some("p1")));
    // Customer 4 has an invoice, none open: R45-6, an empty sum.
    let ps = vec![entity(4)];
    let f = fail(run(&mut db, &v(BAL, &ps), &[], &ps, &caps()));
    assert_eq!(
        f,
        CalcFailure {
            class: ErrorClass::EmptyResult,
            empty_for: Some("p1".into())
        }
    );
}

#[test]
fn null_child_amount_refuses() {
    let mut db = balance_fixture();
    // Neither guard fires on the fixture, also with the NULL-FK invoice.
    add_orphan_invoice(&db);
    let ps = vec![entity(2)];
    let rs = run(&mut db, &v(BAL, &ps), &[], &ps, &caps()).unwrap();
    assert_eq!(rs.rows, vec![vec![CellValue::Real(70.0)]]);
    // A payment of NULL is "unknown", never "paid 0".
    let mut db = balance_fixture();
    db.execute_batch("INSERT INTO payments VALUES (6,2,5,NULL,'2026-03-15');")
        .unwrap();
    let f = fail(run(&mut db, &v(BAL, &ps), &[], &ps, &caps()));
    assert_eq!(f, check_failed(None));
}

#[test]
fn null_parent_amount_refuses() {
    let mut db = balance_fixture();
    db.execute_batch("INSERT INTO invoices VALUES (9998,2,NULL,'open','2026-03-09',0);")
        .unwrap();
    let ps = vec![entity(1)];
    let f = fail(run(&mut db, &v(BAL, &ps), &[], &ps, &caps()));
    assert_eq!(f, check_failed(None));
}

#[test]
fn balance_child_scan_uses_fk_index() {
    let db = balance_fixture();
    let mut sch = schema();
    sch.joins = sch.conventional_joins();
    for (i, (t, c)) in snapshot_index_columns(&sch).iter().enumerate() {
        db.execute_batch(&format!("CREATE INDEX \"ix{i}\" ON \"{t}\"(\"{c}\")"))
            .unwrap();
    }
    let val = validate(BAL, &sch, &public(), &[entity(1)]).unwrap();
    let mut st = db
        .prepare(&format!("EXPLAIN QUERY PLAN {}", val.sql))
        .unwrap();
    let lines: Vec<String> = st
        .query_map(rusqlite::named_params! {":p1": 1}, |r| {
            r.get::<_, String>(3)
        })
        .unwrap()
        .map(|x| x.unwrap())
        .collect();
    let child = lines
        .iter()
        .find(|l| l.split_whitespace().nth(1) == Some("_p_p"))
        .unwrap_or_else(|| panic!("no line for the child: {lines:?}"));
    assert!(
        child.contains("USING INDEX") || child.contains("USING COVERING INDEX"),
        "{lines:?}"
    );
    // The index it names is the one on payments(invoice_id).
    let ix = child
        .split("INDEX ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let on: (String, String) = db
        .query_row(
            "SELECT i.tbl_name, c.name FROM sqlite_master i, pragma_index_info(i.name) c \
             WHERE i.type = 'index' AND i.name = ?1",
            [ix],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        on,
        ("payments".to_string(), "invoice_id".to_string()),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("USE TEMP B-TREE FOR GROUP BY")),
        "{lines:?}"
    );
}

#[test]
fn balance_runs_under_caps() {
    let mut db = balance_fixture();
    heavy(&db, 200_000);
    db.execute_batch(
        "INSERT INTO payments SELECT id, customer_id, id, 1.0, '2026-04-02' \
         FROM invoices WHERE id >= 100000;",
    )
    .unwrap();
    let ps = vec![entity(1)];
    let val = v(BAL, &ps);
    // S: the VM steps of the method's own SQL.
    let ops = Arc::new(AtomicU64::new(0));
    let o = Arc::clone(&ops);
    db.progress_handler(
        1,
        Some(move || {
            o.fetch_add(1, Ordering::Relaxed);
            false
        }),
    )
    .unwrap();
    {
        let mut st = db.prepare(&val.sql).unwrap();
        let mut q = st.query(rusqlite::named_params! {":p1": 1}).unwrap();
        while q.next().unwrap().is_some() {}
    }
    db.progress_handler(0, None::<fn() -> bool>).unwrap();
    let s = ops.load(Ordering::Relaxed);
    assert!(s > 100_000, "{s}");
    let roomy = Caps {
        steps: 3 * s,
        ..caps()
    };
    run(&mut db, &val, &[], &ps, &roomy).unwrap();
    let tight = Caps {
        steps: s / 2,
        ..caps()
    };
    let f = fail(run(&mut db, &val, &[], &ps, &tight));
    assert_eq!((f.class, f.empty_for), (ErrorClass::StepCap, None));
}

// ------------------------------------------- plan 49 T6 (R49-2) ----

use saiife_shield::calc::like_contains;

/// tickets(id, notes FREE TEXT): synthetic notes with wildcards, a
/// backslash, and Danish letters in two cases.
fn notes_db() -> (rusqlite::Connection, saiife_shield::schema::Schema) {
    use saiife_shield::schema::{ColType, ColumnClass, ColumnInfo, Schema, TableInfo};
    let col = |name: &str, ty: ColType, class: ColumnClass| ColumnInfo {
        name: name.into(),
        ty,
        class,
        alias: None,
    };
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE tickets(id INTEGER, notes TEXT);\
         INSERT INTO tickets VALUES (1, '100% paid'), (2, '100 paid'), (3, 'a_b'), \
         (4, 'axb'), (5, 'rykker sendt'), (6, 'Rykker sendt igen'), (7, 'a\\b'), \
         (8, 'Ærø levering'), (9, 'ærø afhentning'), (10, NULL), (11, 'ab');",
    )
    .unwrap();
    let schema = Schema {
        dataset: "crm".parse().unwrap(),
        tables: vec![TableInfo {
            name: "tickets".into(),
            alias: None,
            rows: 11,
            columns: vec![
                col("id", ColType::Integer, ColumnClass::Sensitive),
                col("notes", ColType::Text, ColumnClass::FreeText),
            ],
        }],
        entities: vec![],
        joins: vec![],
        row_keys: vec![],
    };
    (db, schema)
}

fn phrase_count(phrase: &str) -> i64 {
    let (mut db, schema) = notes_db();
    let ps = vec![Param {
        name: "p1".into(),
        ty: ParamType::Phrase,
        bound: Some(Bound::Phrase(phrase.into())),
        display: String::new(),
        role: None,
    }];
    let val = validate(
        "SELECT COUNT(*) AS n FROM tickets t WHERE t.notes LIKE :p1",
        &schema,
        &[],
        &ps,
    )
    .unwrap();
    let rs = run(&mut db, &val, &[], &ps, &caps()).unwrap();
    match rs.rows[0][0] {
        CellValue::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

#[test]
fn like_contains_escapes() {
    assert_eq!(like_contains("rykker sendt"), "%rykker sendt%");
    assert_eq!(like_contains("100%"), "%100\\%%");
    assert_eq!(like_contains("a_b"), "%a\\_b%");
    assert_eq!(like_contains("a\\b"), "%a\\\\b%");
    assert_eq!(like_contains("æøå"), "%æøå%");
}

#[test]
fn phrase_wildcards_are_literal() {
    // Unescaped, `%100%%` would match both 100 rows and `%a_b%` both a?b.
    assert_eq!(phrase_count("100%"), 1);
    assert_eq!(phrase_count("a_b"), 1);
    assert_eq!(phrase_count("a\\b"), 1);
    assert_eq!(phrase_count("%"), 1);
    assert_eq!(phrase_count("_"), 1);
    assert_eq!(phrase_count("paid"), 2);
}

#[test]
fn phrase_case_rule() {
    // a–z in any case (SQLite LIKE); æ ø å only as written.
    assert_eq!(phrase_count("Rykker"), 2);
    assert_eq!(phrase_count("RYKKER SENDT"), 2);
    assert_eq!(phrase_count("Ærø"), 1);
    assert_eq!(phrase_count("ærø"), 1);
    assert_eq!(phrase_count("ingen sådan note"), 0);
}
