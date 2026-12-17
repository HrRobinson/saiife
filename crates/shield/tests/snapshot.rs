//! Plan 43 T3: the sources and the read-only snapshot.

#[path = "fixtures.rs"]
mod fixtures;
#[path = "common/xlsx.rs"]
mod xlsx;

use saiife_shield::schema::ColType;
use saiife_shield::snapshot::{build_snapshot, open_ro, SnapshotInfo};
use saiife_shield::source::{
    Cell, CsvSource, RowSource, SourceTable, SqliteSource, VecSource, XlsxSource,
};
use saiife_shield::ShieldError;
use std::path::Path;
use xlsx::{write_workbook, write_xlsx, Sheet};

fn csv_src(bytes: &[u8], name: &str) -> CsvSource {
    CsvSource::open(Box::new(std::io::Cursor::new(bytes.to_vec())), name).unwrap()
}

fn build(src: &mut dyn RowSource, dir: &Path) -> Result<SnapshotInfo, ShieldError> {
    build_snapshot(src, &dir.join("ds"), &mut |_| {})
}

fn col_types(info: &SnapshotInfo, table: &str) -> Vec<(String, ColType)> {
    let t = info.tables.iter().find(|t| t.0 == table).unwrap();
    t.3.iter().map(|c| (c.0.clone(), c.2)).collect()
}

#[test]
fn csv_round_trip_types() {
    let dir = tempfile::tempdir().unwrap();
    let data = "id,amount,issued,flag,name\n\
                1,10.5,2024-01-31,true,Anna\n\
                2,7,31-01-2024,false,Berg\n\
                3,12.25,01.02.2024,TRUE,Søren\n\
                4,,02/02/2024,false,\n\
                5,0.5,2024-02-29,False,Åse\n";
    let mut src = csv_src(data.as_bytes(), "t.csv");
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(
        col_types(&info, "t"),
        vec![
            ("id".into(), ColType::Integer),
            ("amount".into(), ColType::Real),
            ("issued".into(), ColType::Date),
            ("flag".into(), ColType::Bool),
            ("name".into(), ColType::Text),
        ]
    );
    assert_eq!(info.tables[0].2, 5);
    let c = open_ro(&info.path).unwrap();
    let a: f64 = c
        .query_row("SELECT amount FROM t WHERE id=3", [], |r| r.get(0))
        .unwrap();
    assert_eq!(a, 12.25);
    let d: String = c
        .query_row("SELECT issued FROM t WHERE id=2", [], |r| r.get(0))
        .unwrap();
    assert_eq!(d, "2024-01-31");
    let (b, n): (i64, Option<String>) = c
        .query_row("SELECT flag, name FROM t WHERE id=4", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((b, n), (0, None));
    let null_amount: Option<f64> = c
        .query_row("SELECT amount FROM t WHERE id=4", [], |r| r.get(0))
        .unwrap();
    assert_eq!(null_amount, None);
    let decl: String = c
        .query_row(
            "SELECT group_concat(type, ',') FROM pragma_table_info('t')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(decl, "INTEGER,INTEGER,REAL,DATE,BOOL,TEXT");
}

#[test]
fn semicolon_csv_and_bom() {
    let dir = tempfile::tempdir().unwrap();
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice("Kunde;Beløb\n1;\"a;b\"\n2;x\n".as_bytes());
    let mut src = csv_src(&bytes, "kunder.csv");
    let t = src.tables();
    assert_eq!(t[0].name, "kunder");
    assert_eq!(t[0].columns, vec!["Kunde", "Beløb"]);
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(info.tables[0].3[1].0, "beloeb");
    let c = open_ro(&info.path).unwrap();
    let v: String = c
        .query_row("SELECT beloeb FROM kunder WHERE kunde=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, "a;b");

    // Tab-separated works too; UTF-16 and Latin-1 refuse.
    let mut tsv = csv_src(b"a\tb\n1\t2\n", "x.tsv");
    assert_eq!(tsv.tables()[0].columns, vec!["a", "b"]);
    assert!(tsv.rows("x").unwrap().next().is_some());
    let utf16 = CsvSource::open(
        Box::new(std::io::Cursor::new(vec![0xFF, 0xFE, b'a', 0])),
        "u.csv",
    );
    assert!(utf16.is_err());
    let latin1 = CsvSource::open(
        Box::new(std::io::Cursor::new(b"name\nS\xF8ren\n".to_vec())),
        "l.csv",
    );
    let err = match latin1 {
        Err(e) => e,
        Ok(mut s) => build(&mut s, dir.path().join("l").as_path()).unwrap_err(),
    };
    assert!(matches!(err, ShieldError::Source { .. }), "{err}");
}

// ---- xlsx, written by common/xlsx.rs (no binary fixture is checked in) ----

#[test]
fn xlsx_two_sheets_two_tables() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    write_xlsx(
        &p,
        &[
            (
                "Kunder",
                vec![
                    vec!["Kunde Nr.", "Navn", "By"],
                    vec!["1", "Søren Østergård", "Ærøskøbing"],
                    vec!["2", "Åse Berg", "Aarhus"],
                ],
            ),
            (
                "Fakturaer",
                vec![
                    vec!["id", "kunde", "beløb"],
                    vec!["10", "1", "99.5"],
                    vec!["11", "2", "12"],
                    vec!["12", "2", ""],
                ],
            ),
        ],
    );
    let mut src = XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx").unwrap();
    let names: Vec<String> = src.tables().into_iter().map(|t| t.name).collect();
    assert_eq!(names, vec!["Kunder", "Fakturaer"]);
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(info.tables.len(), 2);
    assert_eq!(info.tables[0].0, "kunder");
    assert_eq!(info.tables[0].1, "Kunder");
    assert_eq!(info.tables[0].2, 2);
    assert_eq!(info.tables[1].2, 3);
    assert_eq!(
        col_types(&info, "kunder"),
        vec![
            ("kunde_nr".into(), ColType::Integer),
            ("navn".into(), ColType::Text),
            ("by".into(), ColType::Text),
        ]
    );
    assert_eq!(
        col_types(&info, "fakturaer")[2],
        ("beloeb".into(), ColType::Real)
    );
    let c = open_ro(&info.path).unwrap();
    let n: String = c
        .query_row("SELECT navn FROM kunder WHERE kunde_nr=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, "Søren Østergård");
}

#[test]
fn sqlite_source_skips_views() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("src.db");
    {
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch(
            "CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT, born TEXT);
             INSERT INTO people VALUES (1, 'Anna', '1980-05-01'), (2, 'Søren', '1975-12-24');
             CREATE TABLE tags (tag TEXT PRIMARY KEY, n INTEGER) WITHOUT ROWID;
             INSERT INTO tags VALUES ('a', 1), ('b', 2), ('c', NULL);
             CREATE VIEW v_people AS SELECT name FROM people;
             CREATE INDEX people_name ON people(name);",
        )
        .unwrap();
    }
    let mut src = SqliteSource::open(&p).unwrap();
    let names: Vec<String> = src.tables().into_iter().map(|t| t.name).collect();
    assert_eq!(names, vec!["people", "tags"]);
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(
        col_types(&info, "people"),
        vec![
            ("id".into(), ColType::Integer),
            ("name".into(), ColType::Text),
            ("born".into(), ColType::Date),
        ]
    );
    assert_eq!(info.tables[1].2, 3);
    // The source file is untouched (opened immutable, read-only).
    let c = open_ro(&info.path).unwrap();
    let s: String = c
        .query_row("SELECT name FROM people WHERE id=2", [], |r| r.get(0))
        .unwrap();
    assert_eq!(s, "Søren");
}

#[test]
fn names_are_cleaned() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = VecSource {
        tables: vec![
            (
                SourceTable {
                    name: "Kunde Data".into(),
                    columns: vec!["Kunde Nr.".into(), "kunde-nr".into(), "Kunde_Nr".into()],
                },
                vec![vec![Cell::Int(1), Cell::Int(2), Cell::Int(3)]],
            ),
            (
                SourceTable {
                    name: "kunde.data".into(),
                    columns: vec!["x".into()],
                },
                vec![vec![Cell::Null]],
            ),
        ],
    };
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(info.tables[0].0, "kunde_data");
    assert_eq!(info.tables[1].0, "kunde_data_2");
    assert_eq!(info.tables[1].1, "kunde.data");
    let cols: Vec<&str> = info.tables[0].3.iter().map(|c| c.0.as_str()).collect();
    assert_eq!(cols, vec!["kunde_nr", "kunde_nr_2", "kunde_nr_3"]);
    assert_eq!(info.tables[0].3[0].1, "Kunde Nr.");
    // An all-empty column is TEXT.
    assert_eq!(info.tables[1].3[0].2, ColType::Text);
}

#[test]
fn limits_refuse() {
    let dir = tempfile::tempdir().unwrap();
    let big = "x".repeat(64 * 1024 + 1);
    let mut src = VecSource {
        tables: vec![(
            SourceTable {
                name: "t".into(),
                columns: vec!["note".into()],
            },
            vec![vec![Cell::Text("ok".into())], vec![Cell::Text(big.clone())]],
        )],
    };
    let err = build(&mut src, dir.path()).unwrap_err();
    let text = err.to_string();
    assert!(
        matches!(&err, ShieldError::Source { table: Some(t), column: Some(c), why, .. }
            if t == "t" && c == "note" && why.contains("64 KiB")),
        "{text}"
    );
    assert!(!text.contains("xxxx"));
    // Nothing is left behind after a refusal.
    assert!(!dir.path().join("ds").join("snapshot.sqlite").exists());
    assert!(!dir.path().join("ds").join("snapshot.sqlite.part").exists());

    // Exactly 64 KiB is fine.
    let mut ok = VecSource {
        tables: vec![(
            SourceTable {
                name: "t".into(),
                columns: vec!["note".into()],
            },
            vec![vec![Cell::Text("y".repeat(64 * 1024))]],
        )],
    };
    build(&mut ok, &dir.path().join("ok")).unwrap();

    // 65 tables and 513 columns refuse with Limit.
    let many = VecSource {
        tables: (0..65)
            .map(|i| {
                (
                    SourceTable {
                        name: format!("t{i}"),
                        columns: vec!["a".into()],
                    },
                    vec![],
                )
            })
            .collect(),
    };
    let mut many = many;
    assert!(matches!(
        build(&mut many, &dir.path().join("m")),
        Err(ShieldError::Limit(_))
    ));
    let mut wide = VecSource {
        tables: vec![(
            SourceTable {
                name: "w".into(),
                columns: (0..513).map(|i| format!("c{i}")).collect(),
            },
            vec![],
        )],
    };
    assert!(matches!(
        build(&mut wide, &dir.path().join("w")),
        Err(ShieldError::Limit(_))
    ));
}

#[test]
fn errors_never_quote_cells() {
    let dir = tempfile::tempdir().unwrap();
    let data = "id,name\n1,Anna\n2,Søren Ærø,extra\n";
    let mut src = csv_src(data.as_bytes(), "people.csv");
    let err = build(&mut src, dir.path()).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("people.csv"), "{text}");
    assert!(text.contains("row 3"), "{text}");
    assert!(!text.contains("Søren"), "{text}");
    assert!(!text.contains("Ærø"), "{text}");
    assert!(!format!("{err:?}").contains("Søren"));
}

#[test]
fn snapshot_is_read_only_and_hashed() {
    let dir = tempfile::tempdir().unwrap();
    let fx = dir.path().join("fx");
    std::fs::create_dir(&fx).unwrap();
    fixtures::write_fixture(&fx, 200, 1).unwrap();
    let f = std::fs::File::open(fx.join("customers.csv")).unwrap();
    let mut src = CsvSource::open(Box::new(f), "customers.csv").unwrap();
    let mut seen = 0;
    let info = build_snapshot(&mut src, &dir.path().join("ds"), &mut |p| {
        assert_eq!(p.table, "customers");
        seen = p.rows_done;
    })
    .unwrap();
    assert_eq!(seen, 200);
    assert_eq!(info.path, dir.path().join("ds").join("snapshot.sqlite"));
    let hex = info.sha256.strip_prefix("sha256:").unwrap();
    assert_eq!(hex.len(), 64);
    assert!(hex
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    // The spool copy is gone.
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    let mut left = left;
    left.sort();
    assert_eq!(left, vec!["ds", "fx"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&info.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400);
    }
    assert_eq!(
        col_types(&info, "customers")
            .into_iter()
            .map(|c| c.1)
            .collect::<Vec<_>>(),
        vec![
            ColType::Integer,
            ColType::Text,
            ColType::Text,
            ColType::Text,
            ColType::Text,
            ColType::Text,
            ColType::Integer,
            ColType::Date,
            ColType::Text,
            ColType::Real,
            ColType::Text,
        ]
    );
    let c = open_ro(&info.path).unwrap();
    assert!(c
        .execute("INSERT INTO customers (id) VALUES (999)", [])
        .is_err());
    let n: i64 = c
        .query_row("SELECT count(*) FROM customers", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 200);
    drop(c);
    // The hash is of the file bytes.
    let bytes = std::fs::read(&info.path).unwrap();
    let d = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let want: String = d.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, want);
    // Written once: a second build into the same dir refuses.
    let mut again = csv_src(b"a\n1\n", "customers.csv");
    assert!(build_snapshot(&mut again, &dir.path().join("ds"), &mut |_| {}).is_err());
}

#[test]
fn danish_text_survives() {
    let dir = tempfile::tempdir().unwrap();
    let data = "id,navn,by\n1,Søren Østergård,Ærø\n2,Åse Berg,København\n3,ÆØÅ æøå,Højer\n";
    let mut src = csv_src(data.as_bytes(), "navne.csv");
    let info = build(&mut src, dir.path()).unwrap();
    let c = open_ro(&info.path).unwrap();
    let mut st = c.prepare("SELECT navn, by FROM navne ORDER BY id").unwrap();
    let got: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        got,
        vec![
            ("Søren Østergård".into(), "Ærø".into()),
            ("Åse Berg".into(), "København".into()),
            ("ÆØÅ æøå".into(), "Højer".into()),
        ]
    );
}

// ---- fix round 1: private files, spool inside the stage, small items ----

#[test]
fn spool_stays_inside_the_stage() {
    let dir = tempfile::tempdir().unwrap();
    let stage = dir.path().join("crm").join("stage");
    let fx = dir.path().join("fx");
    std::fs::create_dir(&fx).unwrap();
    fixtures::write_fixture(&fx, 30, 3).unwrap();
    let f = std::fs::File::open(fx.join("customers.csv")).unwrap();
    let mut src = CsvSource::open(Box::new(f), "customers.csv").unwrap();
    let mut spool_in_stage = false;
    let mut spool_outside = false;
    build_snapshot(&mut src, &stage, &mut |_| {
        let names = |p: &Path| -> Vec<String> {
            std::fs::read_dir(p)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        spool_in_stage |= names(&stage)
            .iter()
            .any(|n| n.starts_with(".saiife-import-"));
        spool_outside |= names(&dir.path().join("crm"))
            .iter()
            .any(|n| n.starts_with(".saiife-import-"));
    })
    .unwrap();
    assert!(spool_in_stage && !spool_outside);
    let left: Vec<_> = std::fs::read_dir(&stage)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(left, vec!["snapshot.sqlite"]);
}

#[test]
fn failed_csv_build_leaves_no_spool() {
    let dir = tempfile::tempdir().unwrap();
    let stage = dir.path().join("stage");
    let mut src = csv_src(b"a,b\n1,2\n3,4,5\n", "bad.csv");
    assert!(build_snapshot(&mut src, &stage, &mut |_| {}).is_err());
    drop(src);
    let left: Vec<_> = std::fs::read_dir(&stage).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
    let top: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(top, vec!["stage"]);
}

#[cfg(unix)]
fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn no_sidecars(dir: &Path) -> bool {
    std::fs::read_dir(dir).unwrap().all(|e| {
        let n = e.unwrap().file_name().into_string().unwrap();
        !(n.ends_with("-journal") || n.ends_with("-wal") || n.ends_with("-shm"))
    })
}

#[cfg(unix)]
#[test]
fn part_file_is_private_and_no_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("a").join("b");
    let mut src = csv_src(b"id,name\n1,Anna\n2,Berg\n", "p.csv");
    let mut checked = 0;
    build_snapshot(&mut src, &out, &mut |_| {
        assert_eq!(mode_of(&out.join("snapshot.sqlite.part")), 0o600);
        assert!(no_sidecars(&out));
        checked += 1;
    })
    .unwrap();
    assert!(checked > 0);
    assert!(no_sidecars(&out));
    assert_eq!(mode_of(&out.join("snapshot.sqlite")), 0o400);
    // Every dir it made is 0700.
    assert_eq!(mode_of(&out), 0o700);
    assert_eq!(mode_of(&dir.path().join("a")), 0o700);
}

#[cfg(unix)]
#[test]
fn loose_out_dir_is_tightened() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("ds");
    std::fs::create_dir(&out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut src = csv_src(b"a\n1\n", "x.csv");
    build_snapshot(&mut src, &out, &mut |_| {}).unwrap();
    assert_eq!(mode_of(&out), 0o700);
}

#[cfg(unix)]
#[test]
fn symlinked_part_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("ds");
    std::fs::create_dir(&out).unwrap();
    let target = dir.path().join("victim.txt");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, out.join("snapshot.sqlite.part")).unwrap();
    let mut src = csv_src(b"a\n1\n", "x.csv");
    assert!(build_snapshot(&mut src, &out, &mut |_| {}).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    assert!(!out.join("snapshot.sqlite").exists());
}

#[cfg(unix)]
#[test]
fn symlinked_out_dir_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("ds");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut src = csv_src(b"a\n1\n", "x.csv");
    assert!(build_snapshot(&mut src, &link, &mut |_| {}).is_err());
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
}

#[test]
fn sqlite_with_unsaved_wal_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("w.db");
    {
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch("CREATE TABLE t (a INTEGER); INSERT INTO t VALUES (1);")
            .unwrap();
    }
    std::fs::write(dir.path().join("w.db-wal"), b"pending").unwrap();
    let err = match SqliteSource::open(&p) {
        Err(e) => e,
        Ok(_) => panic!("a database with a -wal file must refuse"),
    };
    assert!(err.to_string().contains("-wal"), "{err}");
    // An empty -wal is fine.
    std::fs::write(dir.path().join("w.db-wal"), b"").unwrap();
    assert!(SqliteSource::open(&p).is_ok());
}

#[test]
fn sqlite_keeps_the_lowest_rowid_and_orders_without_rowid() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("k.db");
    {
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch(
            "CREATE TABLE t (a TEXT);
             INSERT INTO t (rowid, a) VALUES (-9223372036854775808, 'min'), (5, 'five');
             CREATE TABLE w (k INTEGER PRIMARY KEY, v TEXT) WITHOUT ROWID;
             INSERT INTO w VALUES (3, 'c'), (1, 'a'), (2, 'b');",
        )
        .unwrap();
    }
    let mut src = SqliteSource::open(&p).unwrap();
    let rows: Vec<Vec<Cell>> = src.rows("t").unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], vec![Cell::Text("min".into())]);
    let ks: Vec<Cell> = src
        .rows("w")
        .unwrap()
        .map(|r| r.unwrap()[0].clone())
        .collect();
    assert_eq!(ks, vec![Cell::Int(1), Cell::Int(2), Cell::Int(3)]);
}

#[test]
fn huge_digit_strings_stay_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = csv_src(
        b"acct,mixed\n12345678901234567890,1.5\n1,99999999999999999999\n",
        "a.csv",
    );
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(
        col_types(&info, "a"),
        vec![
            ("acct".into(), ColType::Text),
            ("mixed".into(), ColType::Text)
        ]
    );
    let c = open_ro(&info.path).unwrap();
    let v: String = c
        .query_row("SELECT acct FROM a WHERE _rowid=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, "12345678901234567890");
}

// ---- fix round 2 ----

#[cfg(unix)]
#[test]
fn builds_through_a_symlinked_ancestor() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let out = link.join("crm").join("stage");
    let mut src = csv_src(b"id,name\n1,Anna\n", "p.csv");
    let info = build_snapshot(&mut src, &out, &mut |_| {}).unwrap();
    assert!(real.join("crm/stage/snapshot.sqlite").exists());
    let c = open_ro(&info.path).unwrap();
    let n: String = c
        .query_row("SELECT name FROM p WHERE id=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, "Anna");
    // And a SQLite source reached through the symlink.
    let db = real.join("s.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE t (a INTEGER); INSERT INTO t VALUES (7);")
        .unwrap();
    let mut s = SqliteSource::open(&link.join("s.db")).unwrap();
    assert_eq!(s.rows("t").unwrap().count(), 1);
}

#[test]
fn sqlite_table_with_only_blob_columns_and_no_key() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("b.db");
    rusqlite::Connection::open(&p)
        .unwrap()
        .execute_batch(
            "CREATE TABLE b (rowid BLOB, _rowid_ BLOB, oid BLOB);
             INSERT INTO b VALUES (x'01', x'02', x'03'), (x'04', x'05', x'06');",
        )
        .unwrap();
    let mut src = SqliteSource::open(&p).unwrap();
    let rows: Vec<_> = src.rows("b").unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(rows, vec![Vec::<Cell>::new(), Vec::new()]);
}

#[test]
fn open_ro_temp_store_is_memory() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = csv_src(b"a,b\n1,x\n", "t.csv");
    let info = build(&mut src, dir.path()).unwrap();
    let c = open_ro(&info.path).unwrap();
    let ts: i64 = c.query_row("PRAGMA temp_store", [], |r| r.get(0)).unwrap();
    assert_eq!(ts, 2, "sorts must never spill values to temp files");
}

/// I5: a file without a header row would make its first data row the
/// column names (which are allow-listed and sent): refused, without the
/// cell in the error.
#[test]
fn headerless_csv_is_refused() {
    for data in [
        "Søren Ærø,soeren@example.invalid,12345678\nAnna Berg,anna@example.invalid,87654321\n",
        "Anna;2024-01-31\nx;y\n",
        "name,12.50\nx,1\n",
    ] {
        let err = match CsvSource::open(
            Box::new(std::io::Cursor::new(data.as_bytes().to_vec())),
            "people.csv",
        ) {
            Err(e) => e,
            Ok(_) => panic!("a headerless CSV must refuse"),
        };
        let text = err.to_string();
        assert_eq!(
            text,
            "people.csv, table people, row 1: the first row looks like data, not column names"
        );
        for v in ["Søren", "soeren", "1234", "Anna", "2024", "12.5"] {
            assert!(!text.contains(v) && !format!("{err:?}").contains(v), "{v}");
        }
    }
    // A real header with a digit in a name is fine.
    assert!(CsvSource::open(
        Box::new(std::io::Cursor::new(b"id,sales_2024\n1,2\n".to_vec())),
        "ok.csv"
    )
    .is_ok());
}

#[test]
fn headerless_sheet_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    write_xlsx(
        &p,
        &[(
            "Kunder",
            vec![
                vec!["4411", "Anna Berg", "anna@example.invalid"],
                vec!["4412", "Ida Lund", "ida@example.invalid"],
            ],
        )],
    );
    let err = match XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx") {
        Err(e) => e,
        Ok(_) => panic!("a headerless sheet must refuse"),
    };
    assert_eq!(
        err.to_string(),
        "book.xlsx, table Kunder, row 1: the first row looks like data, not column names"
    );
}

/// I6: Danish decimal commas are REAL, converted exactly; a column that
/// mixes them with dot decimals stays TEXT.
#[test]
fn decimal_comma_amounts_are_real() {
    let dir = tempfile::tempdir().unwrap();
    let data = "navn;beløb;blandet;neg\nA;12,50;12,50;-0,5\nB;1.234,50;12.50;-1.000,25\nC;;;\n";
    let mut src = csv_src(data.as_bytes(), "b.csv");
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(
        col_types(&info, "b"),
        vec![
            ("navn".into(), ColType::Text),
            ("beloeb".into(), ColType::Real),
            ("blandet".into(), ColType::Text),
            ("neg".into(), ColType::Real),
        ]
    );
    let c = open_ro(&info.path).unwrap();
    let got: Vec<(Option<f64>, Option<f64>)> = c
        .prepare("SELECT beloeb, neg FROM b ORDER BY _rowid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        got,
        vec![
            (Some(12.5), Some(-0.5)),
            (Some(1234.5), Some(-1000.25)),
            (None, None)
        ]
    );
    let mixed: String = c
        .query_row("SELECT blandet FROM b WHERE navn = 'B'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mixed, "12.50");
    // A dot-thousands value without a decimal part is not a decimal comma.
    let mut src = csv_src("a;b\nx;1.234\ny;12,5\n".as_bytes(), "c.csv");
    let info = build(&mut src, &dir.path().join("c")).unwrap();
    assert_eq!(col_types(&info, "c")[1].1, ColType::Text);
}

/// D1: an xlsx error cell (`#DIV/0!`) refuses, naming sheet, column, row.
#[test]
fn xlsx_error_cell_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    write_xlsx(
        &p,
        &[(
            "Ark",
            vec![vec!["id", "beløb"], vec!["1", "10"], vec!["2", "#DIV/0!"]],
        )],
    );
    let mut src = XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx").unwrap();
    let err = build(&mut src, dir.path()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "book.xlsx, table Ark, column beløb, row 3: a cell holds a spreadsheet error"
    );
}

/// Newer and unknown error values are refused like `#DIV/0!`.
#[test]
fn xlsx_unknown_error_cell_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    for value in ["#SPILL!", "#CALC!", "#GETTING_DATA", "#FOO!"] {
        write_xlsx(
            &p,
            &[
                ("Ok", vec![vec!["id"], vec!["1"]]),
                (
                    "Ark",
                    vec![vec!["id", "beløb"], vec!["1", "10"], vec!["2", value]],
                ),
            ],
        );
        let mut src = XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx").unwrap();
        let err = build(&mut src, dir.path()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "book.xlsx, table Ark, column beløb, row 3: a cell holds a spreadsheet error",
            "{value}"
        );
        // In the header row too, at open.
        write_xlsx(&p, &[("Ark", vec![vec!["id", value], vec!["1", "10"]])]);
        let err = XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx")
            .err()
            .unwrap();
        assert_eq!(
            err.to_string(),
            "book.xlsx, table Ark, row 1: a cell holds a spreadsheet error",
            "{value}"
        );
    }
}

/// An error cell that the reader would drop refuses the sheet: the cell is
/// written again, or its formula comes after its value.
#[test]
fn xlsx_hidden_error_cell_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    let open = |cell: &str| {
        write_xlsx(&p, &[("Ark", vec![vec!["id", "beløb"], vec!["1", cell]])]);
        XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx")
    };
    for (cell, at) in [
        (
            r#"<c r="B2" t="e"><v>#FOO!</v></c><c r="B2"><v>1</v></c>"#,
            "",
        ),
        (r#"<c r="B2" t="e"><v>#FOO!</v><f>1</f></c>"#, ", row 2"),
        (r#"<c r="B2" t="e"><v>#SPILL!</v><f>1</f></c>"#, ", row 2"),
    ] {
        let err = open(cell).err().unwrap();
        assert_eq!(
            err.to_string(),
            format!("book.xlsx, table Ark{at}: {MALFORMED}"),
            "{cell}"
        );
    }
    // Formulas themselves are fine.
    let mut src = open(concat!(
        r#"<c r="B2"><f t="shared" si="0" ref="B2:B3">1+1</f><v>2</v></c></row>"#,
        r#"<row r="3"><c r="A3"><v>2</v></c><c r="B3"><f t="shared" si="0"/><v>2</v></c>"#
    ))
    .unwrap();
    assert_eq!(build(&mut src, dir.path()).unwrap().tables[0].2, 2);
}

/// Opens a one-row sheet with `cell` in B2, and gives the value read.
fn read_cell(dir: &Path, cell: &str) -> Result<Cell, String> {
    let p = dir.join("book.xlsx");
    write_xlsx(&p, &[("Ark", vec![vec!["id", "note"], vec!["1", cell]])]);
    let mut src = XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx")
        .map_err(|e| e.to_string())?;
    let rows: Result<Vec<_>, _> = src.rows("Ark").unwrap().collect();
    Ok(rows.map_err(|e| e.to_string())?[0][1].clone())
}

const MALFORMED: &str =
    "a cell is malformed; open the workbook in a spreadsheet program and save it again";

/// A cell that calamine would read only in part, or with another value,
/// refuses the workbook.
#[test]
fn xlsx_malformed_cell_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let is = "<is><t>synthetic</t></is>";
    for (kind, body) in [
        // A value and inline text.
        (r#" t="e""#, "<v>#FOO!</v><is><t>synthetic</t></is>"),
        (r#" t="e""#, "<v>#N/A</v><is><t>synthetic</t></is>"),
        (r#" t="str""#, "<v>a</v><is><t>synthetic</t></is>"),
        ("", "<v>1</v><is><t>synthetic</t></is>"),
        (r#" t="inlineStr""#, "<is><t>synthetic</t></is><v>a</v>"),
        // Inline text in a cell of another type, and the reverse.
        ("", is),
        (r#" t="e""#, is),
        (r#" t="s""#, is),
        (r#" t="inlineStr""#, "<v>a</v>"),
        // Two values, or a value before its formula.
        ("", "<v>1</v><v>2</v>"),
        (r#" t="e""#, "<v>#FOO!</v><v>a</v>"),
        (r#" t="inlineStr""#, "<is><t>a</t></is><is><t>b</t></is>"),
        ("", "<v>1</v><f>1</f>"),
        // Not a type, or two.
        (r#" t="foo""#, is),
        (r#" t="&#101;""#, is),
        (r#" t="foo""#, ""),
        (r#" t="e" t="str""#, "<v>#FOO!</v>"),
        // Only a part of the value would be read.
        ("", "<v>1<!-- -->2</v>"),
        ("", "<v>1&#50;</v>"),
        ("", "<v><![CDATA[1]]></v>"),
        (r#" t="str""#, "<v><![CDATA[a]]></v>"),
        // Not a shared string number: would be the first string.
        (r#" t="s""#, "<v>a</v>"),
        (r#" t="s""#, "<v> 1</v>"),
        (r#" t="s""#, "<v>99999999999999999999999</v>"),
    ] {
        let cell = format!(r#"<c r="B2"{kind}>{body}</c>"#);
        assert_eq!(
            read_cell(dir.path(), &cell),
            Err(format!("book.xlsx, table Ark, row 2: {MALFORMED}")),
            "{cell}"
        );
    }
    // The same cell twice; a shared string that is not there.
    for (cell, why) in [
        (r#"<c r="B2"><v>1</v></c><c r="B2"><v>2</v></c>"#, MALFORMED),
        (
            r#"<c r="B2" t="s"><v>99</v></c>"#,
            "the sheet could not be read",
        ),
        (r#"<c r="B2"><v>1</w></c>"#, "the sheet could not be read"),
    ] {
        assert_eq!(
            read_cell(dir.path(), cell),
            Err(format!("book.xlsx, table Ark: {why}")),
            "{cell}"
        );
    }
}

/// What spreadsheet programs write is read as before.
#[test]
fn xlsx_ordinary_cells_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let text = |s: &str| Cell::Text(s.into());
    for (cell, want) in [
        (r#"<c r="B2" s="0"/>"#, Cell::Null),
        (r#"<c r="B2" t="s"/>"#, Cell::Null),
        (r#"<c r="B2" s=""><v>-1.5E-3</v></c>"#, Cell::Real(-0.0015)),
        (r#"<c r="B2"><v></v></c>"#, Cell::Null),
        (r#"<c r="B2" t="n"><v>1.5</v></c>"#, Cell::Real(1.5)),
        (r#"<c r="B2"><v>+5</v></c>"#, Cell::Int(5)),
        (r#"<c r="B2" t="b"><v>1</v></c>"#, Cell::Bool(true)),
        (r#"<c r="B2" t="s"><v>1</v></c>"#, text("note")),
        (
            r#"<c r="B2" t="d"><v>2024-01-31</v></c>"#,
            text("2024-01-31"),
        ),
        (r#"<c r="B2"><f>A2+1</f><v>2</v></c>"#, Cell::Int(2)),
        (
            r#"<c r="B2" t="str" cm="1"><f t="array" ref="B2">A2&amp;"b"</f><v>1 &amp; b</v></c>"#,
            text("1 & b"),
        ),
        (r#"<c r="B2" t="str"><f>A1</f><v></v></c>"#, Cell::Null),
        // An error's text in a text cell is text.
        (r#"<c r="B2" t="str"><v>#N/A</v></c>"#, text("#N/A")),
        (
            r#"<c r="B2" t="inlineStr"><is><t>a</t></is></c>"#,
            text("a"),
        ),
        (
            r#"<c r="B2" t="inlineStr"><is><r><rPr><b/></rPr><t xml:space="preserve">a </t></r><r><t>b</t></r></is></c>"#,
            text("a b"),
        ),
        // Some programs repeat the inline text as the value.
        (
            r#"<c r="B2" t="inlineStr"><v>a</v><is><t>a</t></is></c>"#,
            text("a"),
        ),
        ("<c r=\"B2\">\n  <v>7</v>\n </c>\n", Cell::Int(7)),
    ] {
        assert_eq!(read_cell(dir.path(), cell), Ok(want), "{cell}");
    }
}

/// Every error value Excel writes gives the spreadsheet error, with and
/// without a formula, not the malformed cell.
#[test]
fn xlsx_every_error_value_is_a_spreadsheet_error() {
    let dir = tempfile::tempdir().unwrap();
    for value in [
        "#N/A",
        "#DIV/0!",
        "#REF!",
        "#VALUE!",
        "#NAME?",
        "#NULL!",
        "#NUM!",
        "#GETTING_DATA",
        "#SPILL!",
        "#CALC!",
        "#FIELD!",
        "#BLOCKED!",
        "#UNKNOWN!",
        "#CONNECT!",
        "#BUSY!",
        "#PYTHON!",
        "#EXTERNAL!",
        "#FOO!",
    ] {
        for cell in [
            format!(r#"<c r="B2" t="e"><v>{value}</v></c>"#),
            format!(r#"<c r="B2" t="e" vm="1"><f>A2</f><v>{value}</v></c>"#),
        ] {
            assert_eq!(
                read_cell(dir.path(), &cell),
                Err(
                    "book.xlsx, table Ark, column note, row 2: a cell holds a spreadsheet error"
                        .into()
                ),
                "{cell}"
            );
        }
    }
}

/// The check reads the same sheet part as the import, wherever it is.
#[test]
fn xlsx_malformed_cell_is_found_in_any_sheet_part() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    let open = |dir: &str, target: &str, part: &str, cell: &str| {
        let ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let rels = |id: &str, kind: &str, target: &str| {
            format!(
                r#"<Relationships xmlns="{PACKAGE}"><Relationship Id="{id}" Type="{rel}/{kind}" Target="{target}"/></Relationships>"#
            )
        };
        let sheet = |cell: &str| {
            format!(
                r#"<x:worksheet xmlns:x="{ns}"><x:sheetData><x:row r="1"><x:c r="A1" t="inlineStr"><x:is><x:t>note</x:t></x:is></x:c></x:row><x:row r="2">{cell}</x:row></x:sheetData></x:worksheet>"#
            )
        };
        xlsx::write_parts(
            &p,
            &[
                (
                    "_rels/.rels",
                    &rels("r1", "officeDocument", &format!("{dir}book.xml")),
                ),
                (
                    &format!("{}book.xml", dir.trim_start_matches('/')),
                    &format!(
                        r#"<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets><sheet name="A &amp; B" sheetId="1" r:id="r1"/></sheets></workbook>"#
                    ),
                ),
                (
                    &format!("{}_rels/book.xml.rels", dir.trim_start_matches('/')),
                    &rels("r1", "worksheet", target),
                ),
                // A decoy where a sheet usually is.
                ("xl/worksheets/sheet1.xml", &sheet("")),
                (part, &sheet(cell)),
            ],
        );
        XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx")
    };
    for (dir, target, part) in [
        ("xl/", "worksheets/data.xml", "xl/worksheets/data.xml"),
        ("/xl/", "/xl/worksheets/data.xml", "xl/worksheets/data.xml"),
        ("xl/", "worksheets/Data.xml", "XL\\Worksheets\\data.XML"),
        ("other/", "data.xml", "other/data.xml"),
        ("", "data.xml", "data.xml"),
    ] {
        let good = r#"<x:c r="A2" t="str"><x:v>a</x:v></x:c>"#;
        let mut src = open(dir, target, part, good).unwrap();
        let rows: Vec<_> = src.rows("A & B").unwrap().map(Result::unwrap).collect();
        assert_eq!(rows, [[Cell::Text("a".into())]], "{part}");
        let bad = r#"<x:c r="A2" t="e"><x:v>#FOO!</x:v><x:is><x:t>a</x:t></x:is></x:c>"#;
        let err = open(dir, target, part, bad).err().unwrap();
        assert_eq!(
            err.to_string(),
            format!("book.xlsx, table A & B, row 2: {MALFORMED}"),
            "{part}"
        );
    }
}

// ---- the check and the import read the same thing ----

const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const OFFICE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const PACKAGE: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

fn rels(items: &[(&str, &str, &str)]) -> String {
    let mut x = format!(r#"<Relationships xmlns="{PACKAGE}">"#);
    for (id, kind, target) in items {
        x.push_str(&format!(
            r#"<Relationship Id="{id}" Type="{OFFICE}/{kind}" Target="{target}"/>"#
        ));
    }
    x + "</Relationships>"
}

fn book(inner: &str) -> String {
    format!(r#"<workbook xmlns="{MAIN}" xmlns:r="{OFFICE}" xmlns:o="urn:other">{inner}</workbook>"#)
}

fn sheet(rows: &str) -> String {
    format!(
        r#"<worksheet xmlns="{MAIN}" xmlns:o="urn:other"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>note</t></is></c></row>{rows}</sheetData></worksheet>"#
    )
}

const GOOD: &str = r#"<row r="2"><c r="A2"><v>1</v></c></row>"#;
const BAD: &str = r#"<row r="2"><c r="A2"><v>1</v><v>2</v></c></row>"#;
const ONE_SHEET: &str = r#"<sheets><sheet name="Ark" sheetId="1" r:id="r1"/></sheets>"#;

/// The parts of a workbook with one sheet, with some replaced or added.
fn package(changes: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut parts = vec![
        (
            "_rels/.rels".to_string(),
            rels(&[("d", "officeDocument", "xl/workbook.xml")]),
        ),
        ("xl/workbook.xml".into(), book(ONE_SHEET)),
        (
            "xl/_rels/workbook.xml.rels".into(),
            rels(&[("r1", "worksheet", "worksheets/sheet1.xml")]),
        ),
        ("xl/worksheets/sheet1.xml".into(), sheet(GOOD)),
    ];
    for (name, body) in changes {
        match parts.iter_mut().find(|p| p.0 == *name) {
            Some(p) => p.1 = body.to_string(),
            None => parts.push((name.to_string(), body.to_string())),
        }
    }
    parts
}

/// The tables and cells read, or the refusal.
fn read_package(
    dir: &Path,
    parts: &[(String, String)],
) -> Result<Vec<(String, Vec<Cell>)>, String> {
    let p = dir.join("book.xlsx");
    let parts: Vec<(&str, &str)> = parts.iter().map(|p| (&*p.0, &*p.1)).collect();
    xlsx::write_parts(&p, &parts);
    let mut src = XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx")
        .map_err(|e| e.to_string())?;
    src.tables()
        .iter()
        .map(|t| {
            let rows: Result<Vec<_>, _> = src.rows(&t.name).unwrap().collect();
            Ok((t.name.clone(), rows.map_err(|e| e.to_string())?.concat()))
        })
        .collect()
}

/// A package the check could read in another way than the import, or that a
/// spreadsheet program would show differently, is refused.
#[test]
fn xlsx_ambiguous_package_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let good = read_package(dir.path(), &package(&[])).unwrap();
    assert_eq!(good, [("Ark".to_string(), vec![Cell::Int(1)])]);
    let two = r#"<sheets><sheet name="Ark" sheetId="1" r:id="r1"/><sheet name="B" sheetId="2" r:id="r2"/></sheets>"#;
    let (r2, bad, good) = (
        rels(&[
            ("r1", "worksheet", "worksheets/sheet1.xml"),
            ("r2", "worksheet", "worksheets/sheet2.xml"),
        ]),
        sheet(BAD),
        sheet(GOOD),
    );
    let one_rel = |t: &str| rels(&[("r1", "worksheet", t)]);
    let cell = |c: &str| sheet(&format!(r#"<row r="2">{c}</row>"#));
    let is = |x: &str| cell(&format!(r#"<c r="A2" t="inlineStr"><is>{x}</is></c>"#));
    let raw = |inner: &str| {
        format!(r#"<worksheet xmlns="{MAIN}" xmlns:o="urn:other">{inner}</worksheet>"#)
    };
    let (wb, wr, s1) = (
        "xl/workbook.xml",
        "xl/_rels/workbook.xml.rels",
        "xl/worksheets/sheet1.xml",
    );
    let s2 = "xl/worksheets/sheet2.xml";
    let no_target = format!(
        r#"<Relationships xmlns="{PACKAGE}"><Relationship Id="a" Type="{OFFICE}/officeDocument" Target="xl/workbook.xml"/><Relationship Id="b" Type="{OFFICE}/officeDocument"/></Relationships>"#
    );
    let rows = |x: &str| format!("<sheetData>{x}</sheetData>");
    let dates = format!(
        r#"<styleSheet xmlns="{MAIN}"><cellXfs><xf numFmtId="14"/></cellXfs></styleSheet>"#
    );
    let mut passed = Vec::new();
    for (what, changes) in [
        // The workbook part.
        (
            "an office document without a file name",
            vec![
                ("_rels/.rels", rels(&[("d", "officeDocument", "xl/")])),
                ("xl/", book(ONE_SHEET)),
                ("xl/_rels/.rels", one_rel("worksheets/sheet2.xml")),
                (s1, bad.clone()),
                (s2, good.clone()),
            ],
        ),
        (
            "an office document without a target",
            vec![("_rels/.rels", no_target)],
        ),
        (
            "two office documents",
            vec![(
                "_rels/.rels",
                rels(&[
                    ("a", "officeDocument", "xl/other.xml"),
                    ("b", "officeDocument", "xl/workbook.xml"),
                ]),
            )],
        ),
        // The list of sheets.
        (
            "a nested workbook element",
            vec![
                (
                    wb,
                    book(&two.replace("<sheet name=\"B\"", "<workbook/><sheet name=\"B\"")),
                ),
                (wr, r2.clone()),
                (s2, bad.clone()),
            ],
        ),
        (
            "a sheet outside the sheet list",
            vec![(
                wb,
                book(&format!(
                    "{ONE_SHEET}<o:x>{}</o:x>",
                    r#"<sheet name="B" sheetId="2" r:id="r1"/>"#
                )),
            )],
        ),
        (
            "a sheet of another vocabulary",
            vec![(
                wb,
                book(r#"<sheets><o:sheet name="Ark" sheetId="1" r:id="r1"/></sheets>"#),
            )],
        ),
        (
            "two sheets of one name",
            vec![
                (wb, book(&two.replace("\"B\"", "\"Ark\""))),
                (wr, r2.clone()),
                (s2, good.clone()),
            ],
        ),
        (
            "two relationship ids",
            vec![(
                wb,
                book(r#"<sheets><sheet name="Ark" sheetId="1" r:id="r1" o:id="r1"/></sheets>"#),
            )],
        ),
        (
            "a relationship id used twice",
            vec![(
                wr,
                rels(&[
                    ("r1", "worksheet", "worksheets/sheet2.xml"),
                    ("r1", "worksheet", "worksheets/sheet1.xml"),
                ]),
            )],
        ),
        (
            "a date system set by another vocabulary",
            vec![(
                wb,
                book(&format!(r#"<o:workbookPr date1904="1"/>{ONE_SHEET}"#)),
            )],
        ),
        // Part paths.
        (
            "a path with a parent folder",
            vec![
                (wr, one_rel("../xl/worksheets/sheet1.xml")),
                ("xl/../xl/worksheets/sheet1.xml", good.clone()),
            ],
        ),
        (
            "an escaped path",
            vec![
                (wr, one_rel("worksheets/sheet%31.xml")),
                ("xl/worksheets/sheet%31.xml", good.clone()),
            ],
        ),
        (
            "parts that differ in case only",
            vec![("xl/worksheets/Sheet1.xml", good.clone())],
        ),
        (
            "shared strings in another part",
            vec![
                (
                    wr,
                    rels(&[
                        ("r1", "worksheet", "worksheets/sheet1.xml"),
                        ("s", "sharedStrings", "strings.xml"),
                    ]),
                ),
                (
                    "xl/strings.xml",
                    format!(r#"<sst xmlns="{MAIN}"><si><t>a</t></si></sst>"#),
                ),
                (
                    "xl/sharedStrings.xml",
                    format!(r#"<sst xmlns="{MAIN}"><si><t>b</t></si></sst>"#),
                ),
                (s1, cell(r#"<c r="A2" t="s"><v>0</v></c>"#)),
            ],
        ),
        (
            "shared strings without a link",
            vec![
                (
                    "xl/sharedStrings.xml",
                    format!(r#"<sst xmlns="{MAIN}"><si><t>b</t></si></sst>"#),
                ),
                (s1, cell(r#"<c r="A2" t="s"><v>0</v></c>"#)),
            ],
        ),
        (
            "a style without a link",
            vec![
                (
                    "xl/styles.xml",
                    format!(
                        r#"<styleSheet xmlns="{MAIN}"><cellXfs><xf numFmtId="0"/><xf numFmtId="14"/></cellXfs></styleSheet>"#
                    ),
                ),
                (s1, cell(r#"<c r="A2" s="1"><v>45000</v></c>"#)),
            ],
        ),
        // Attributes that two readers could see differently.
        (
            "a second sheet id after a form feed",
            vec![
                (
                    wb,
                    book("<sheets><sheet name=\"Ark\" r:id=\"r1\" \u{c}id=\"r2\"/></sheets>"),
                ),
                (wr, r2.clone()),
                (s2, bad.clone()),
            ],
        ),
        (
            "a second sheet id with two prefixes",
            vec![
                (
                    wb,
                    book(r#"<sheets><sheet name="Ark" r:id="r1" a:b:id="r2"/></sheets>"#),
                ),
                (wr, r2.clone()),
                (s2, bad.clone()),
            ],
        ),
        (
            "a type after a form feed",
            vec![(s1, cell("<c r=\"A2\" \u{c}t=\"str\"><v>1</v></c>"))],
        ),
        (
            "a place after a form feed",
            vec![(s1, cell("<c r=\"A2\" \u{c}r=\"A7\"><v>1</v></c>"))],
        ),
        (
            "a date system after a form feed",
            vec![(
                wb,
                book(&format!("<workbookPr \u{c}date1904=\"1\"/>{ONE_SHEET}")),
            )],
        ),
        (
            "an escaped relationship type",
            vec![(
                "_rels/.rels",
                rels(&[
                    ("a", "officeDocumen&#116;", "xl/other.xml"),
                    ("b", "officeDocument", "xl/workbook.xml"),
                ]),
            )],
        ),
        // Styles.
        (
            "the first style without a link",
            vec![
                ("xl/styles.xml", dates.clone()),
                (s1, cell(r#"<c r="A2" s="0"><v>45000</v></c>"#)),
            ],
        ),
        (
            "a style of a missing part",
            vec![
                (
                    wr,
                    rels(&[
                        ("r1", "worksheet", "worksheets/sheet1.xml"),
                        ("s", "styles", "styles.xml"),
                    ]),
                ),
                (s1, cell(r#"<c r="A2" s="1"><v>45000</v></c>"#)),
            ],
        ),
        (
            "a style that is not a number",
            vec![
                (
                    wr,
                    rels(&[
                        ("r1", "worksheet", "worksheets/sheet1.xml"),
                        ("s", "styles", "styles.xml"),
                    ]),
                ),
                ("xl/styles.xml", dates.clone()),
                (s1, cell(r#"<c r="A2" s="+1"><v>45000</v></c>"#)),
            ],
        ),
        // Values that are not numbers.
        (
            "a number that is none",
            vec![(s1, cell(r#"<c r="A2"><v>NaN</v></c>"#))],
        ),
        (
            "a number with a space",
            vec![(s1, cell(r#"<c r="A2"><v>5 </v></c>"#))],
        ),
        (
            "text in a number cell",
            vec![(s1, cell(r#"<c r="A2"><v>#FOO!</v></c>"#))],
        ),
        (
            "a row number past the last row",
            vec![(s1, sheet(r#"<row r="18446744073709551615"/><row/>"#))],
        ),
        // The sheet part.
        (
            "a worksheet without cell data",
            vec![(s1, raw("<sheetPr/>"))],
        ),
        (
            "a macro sheet linked as a worksheet",
            vec![(s1, good.replace("worksheet", "macrosheet"))],
        ),
        (
            "a second cell table",
            vec![(s1, raw(&format!("{}{}", rows(GOOD), rows(BAD))))],
        ),
        (
            "a nested cell table",
            vec![(s1, raw(&format!("<o:x>{}</o:x>{}", rows(GOOD), rows(BAD))))],
        ),
        (
            "a document type",
            vec![(s1, format!("<!DOCTYPE worksheet>{good}"))],
        ),
        (
            "a value of another vocabulary",
            vec![(s1, cell(r#"<c r="A2"><o:v>1</o:v></c>"#))],
        ),
        (
            "a cell of another vocabulary",
            vec![(s1, cell(r#"<o:c r="A2"><v>1</v></o:c>"#))],
        ),
        (
            "a cell outside a row",
            vec![(s1, sheet(r#"<c r="A2"><v>1</v></c>"#))],
        ),
        (
            "a cell in an unknown element",
            vec![(s1, cell(r#"<o:x><c r="A2"><v>1</v></c></o:x>"#))],
        ),
        (
            "a cell in another row",
            vec![(s1, cell(r#"<c r="A3"><v>1</v></c>"#))],
        ),
        // Inline text.
        (
            "text in an unknown element",
            vec![(s1, is("<o:x><t>a</t></o:x>"))],
        ),
        ("text beside the text", vec![(s1, is("<t>a</t>b"))]),
        ("nested text", vec![(s1, is("<t>a<t>b</t>c</t>"))]),
        ("nested inline text", vec![(s1, is("<is><t>a</t></is>"))]),
        ("a value in inline text", vec![(s1, is("<t>a</t><v>1</v>"))]),
        (
            "a formula in inline text",
            vec![(s1, is("<t>a</t><f>1</f>"))],
        ),
        (
            "a cell in inline text",
            vec![(s1, is(r#"<t>a</t><c r="A3"/>"#))],
        ),
        (
            "nested phonetic text",
            vec![(
                s1,
                is("<t>a</t><rPh sb=\"0\" eb=\"1\"><rPh/><t>b</t></rPh>"),
            )],
        ),
        (
            "inline text in phonetic text",
            vec![(s1, is("<t>a</t><rPh sb=\"0\" eb=\"1\"><is/></rPh>"))],
        ),
        (
            "text in run properties",
            vec![(s1, is("<r><rPr><t>b</t></rPr><t>a</t></r>"))],
        ),
        (
            "text of another vocabulary",
            vec![(s1, is("<t>a</t><o:t>b</o:t>"))],
        ),
        // The same form in the shared strings.
        (
            "nested text in a shared string",
            vec![
                (
                    wr,
                    rels(&[
                        ("r1", "worksheet", "worksheets/sheet1.xml"),
                        ("s", "sharedStrings", "sharedStrings.xml"),
                    ]),
                ),
                (
                    "xl/sharedStrings.xml",
                    format!(r#"<sst xmlns="{MAIN}"><si><t>a<t>b</t>c</t></si></sst>"#),
                ),
                (s1, cell(r#"<c r="A2" t="s"><v>0</v></c>"#)),
            ],
        ),
    ] {
        let changes: Vec<(&str, &str)> = changes.iter().map(|c| (c.0, &*c.1)).collect();
        let parts = package(&changes);
        if let Ok(read) = read_package(dir.path(), &parts) {
            let shown: Vec<String> = read
                .iter()
                .map(|(t, cells)| {
                    let c: Vec<String> = cells
                        .iter()
                        .map(|c| match c {
                            Cell::Text(t) => t.clone(),
                            Cell::Int(i) => i.to_string(),
                            c => format!("{c:?}"),
                        })
                        .collect();
                    format!("{t}: {}", c.join(","))
                })
                .collect();
            passed.push(format!("{what} -> {}", shown.join(" | ")));
        }
    }
    assert!(passed.is_empty(), "imported:\n{}", passed.join("\n"));
    // An entry name twice in the zip file.
    let p = dir.path().join("book.xlsx");
    let parts = package(&[("xl/worksheets/sheet2.xml", &good)]);
    let parts: Vec<(&str, &str)> = parts.iter().map(|p| (&*p.0, &*p.1)).collect();
    xlsx::write_parts(&p, &parts);
    let mut bytes = std::fs::read(&p).unwrap();
    let (from, to) = (b"xl/worksheets/sheet2.xml", b"xl/worksheets/sheet1.xml");
    for i in 0..bytes.len() - from.len() {
        if bytes[i..].starts_with(from) {
            bytes[i..i + to.len()].copy_from_slice(to);
        }
    }
    std::fs::write(&p, &bytes).unwrap();
    assert!(XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx").is_err());
}

/// What ordinary programs write around the cells is accepted.
#[test]
fn xlsx_ordinary_package_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let (wb, wr, s1) = (
        "xl/workbook.xml",
        "xl/_rels/workbook.xml.rels",
        "xl/worksheets/sheet1.xml",
    );
    let strings = |x: &str| format!(r#"<sst xmlns="{MAIN}" count="1" uniqueCount="1">{x}</sst>"#);
    let shared = sheet(r#"<row r="2" spans="1:1"><c r="A2" s="0" t="s"><v>0</v></c></row>"#);
    let linked = rels(&[
        ("r1", "worksheet", "/xl/worksheets/sheet1.xml"),
        ("s", "sharedStrings", "sharedStrings.xml"),
        ("t", "styles", "styles.xml"),
        ("th", "theme", "theme/theme1.xml"),
    ]);
    let styles = format!(
        r#"<styleSheet xmlns="{MAIN}"><cellXfs count="1"><xf numFmtId="0"/></cellXfs></styleSheet>"#
    );
    let strict = |x: &str| {
        x.replace(MAIN, "http://purl.oclc.org/ooxml/spreadsheetml/main")
            .replace(
                OFFICE,
                "http://purl.oclc.org/ooxml/officeDocument/relationships",
            )
    };
    let text = |s: &str| Cell::Text(s.into());
    for (what, changes, want) in [
        (
            // With other vocabularies around the cells, as Excel writes it.
            "extensions",
            vec![
                (
                    wb,
                    book(&format!(
                        r#"<fileVersion appName="xl"/><workbookPr date1904="0"/><o:x><o:y/></o:x>{ONE_SHEET}<calcPr calcId="1"/><extLst><ext uri="u"><o:workbookPr chartTrackingRefBase="1"/></ext></extLst>"#
                    )),
                ),
                (
                    s1,
                    format!(
                        r#"<worksheet xmlns="{MAIN}" xmlns:o="urn:other"><sheetPr/><dimension ref="A1:A2"/><sheetData><row r="1" o:d="0.25"><c r="A1" t="inlineStr"><is><t>note</t></is></c></row>{GOOD}</sheetData><pageMargins left="1"/><extLst><ext uri="u"><o:c><o:v>1</o:v></o:c></ext></extLst></worksheet>"#
                    ),
                ),
            ],
            Cell::Int(1),
        ),
        (
            "rich and phonetic text",
            vec![
                (wr, linked.clone()),
                ("xl/styles.xml", styles.clone()),
                (
                    "xl/sharedStrings.xml",
                    strings(
                        r#"<si><r><rPr><b/><sz val="11"/></rPr><t xml:space="preserve">a </t></r><r><t>b</t></r><rPh sb="0" eb="1"><r><t>c</t></r></rPh><rPh sb="1" eb="2"><t>d</t></rPh><phoneticPr fontId="1"/></si>"#,
                    ),
                ),
                (s1, shared.clone()),
            ],
            text("a b"),
        ),
        (
            "the strict form",
            vec![
                (
                    "_rels/.rels",
                    strict(&rels(&[("d", "officeDocument", "xl/workbook.xml")])),
                ),
                (wb, strict(&book(ONE_SHEET))),
                (wr, strict(&linked)),
                (
                    "xl/sharedStrings.xml",
                    strict(&strings("<si><t>a</t></si>")),
                ),
                (s1, strict(&shared)),
            ],
            text("a"),
        ),
        (
            "parts without a link that no cell uses",
            vec![
                ("xl/styles.xml", styles.clone()),
                ("xl/sharedStrings.xml", strings("")),
            ],
            Cell::Int(1),
        ),
        (
            "rows and cells without a reference",
            vec![(s1, sheet("<row><c><v>1</v></c></row>"))],
            Cell::Int(1),
        ),
    ] {
        let changes: Vec<(&str, &str)> = changes.iter().map(|c| (c.0, &*c.1)).collect();
        assert_eq!(
            read_package(dir.path(), &package(&changes)),
            Ok(vec![("Ark".to_string(), vec![want])]),
            "{what}"
        );
    }
}

const UNREADABLE: &str = "book.xlsx: the file is not a readable xlsx workbook";

/// A workbook with a macro sheet is refused as a whole, whatever the
/// sheet's state and place; chart and dialog sheets do not refuse it.
#[test]
fn xlsx_with_a_macro_sheet_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    let rows = || vec![vec!["id", "city"], vec!["1", "Aarhus"]];
    let open = |kind: &str, state: &str, first: bool| {
        let mut sheets = vec![
            Sheet {
                name: "Data",
                kind: "worksheet",
                state: "visible",
                rows: rows(),
            },
            Sheet {
                name: "Other",
                kind,
                state,
                rows: rows(),
            },
        ];
        if first {
            sheets.reverse();
        }
        write_workbook(&p, &sheets);
        XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx")
    };
    for state in ["visible", "hidden", "veryHidden"] {
        for first in [false, true] {
            for kind in ["xlMacrosheet", "xlIntlMacrosheet", "somethingElse"] {
                let err = open(kind, state, first).err().unwrap();
                assert_eq!(err.to_string(), UNREADABLE, "{kind} {state} {first}");
            }
            for kind in ["worksheet", "chartsheet", "dialogsheet"] {
                let mut src = open(kind, state, first).unwrap();
                assert_eq!(src.tables().len(), 2, "{kind} {state} {first}");
                let out = tempfile::tempdir().unwrap();
                assert_eq!(build(&mut src, out.path()).unwrap().tables.len(), 2);
            }
        }
    }
}

/// An encrypted workbook's container (a compound file) stays refused with a
/// readable workbook behind it, also when the encrypted part is not in the
/// container's root folder.
#[test]
fn xlsx_behind_an_encrypted_container_is_refused() {
    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }
    const NONE: [u8; 4] = [0xFF; 4];
    const END: [u8; 4] = [0xFE, 0xFF, 0xFF, 0xFF];
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("book.xlsx");
    write_xlsx(&p, &[("Data", vec![vec!["id"], vec!["1"]])]);
    let zip = std::fs::read(&p).unwrap();
    // Header, one sector table, one directory sector.
    let mut bytes = vec![0u8; 1536];
    put(
        &mut bytes,
        0,
        &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
    );
    put(&mut bytes, 24, &[0x3E, 0, 3, 0, 0xFE, 0xFF, 9, 0, 6, 0]);
    put(&mut bytes, 44, &[1]); // sector tables
    put(&mut bytes, 48, &[1]); // the directory's sector
    put(&mut bytes, 57, &[0x10]); // 4096: the small stream limit
    put(&mut bytes, 60, &END);
    put(&mut bytes, 68, &END);
    for at in (80..512).step_by(4) {
        put(&mut bytes, at, &NONE);
    }
    put(&mut bytes, 512, &[0xFD, 0xFF, 0xFF, 0xFF]);
    put(&mut bytes, 516, &END);
    for at in (520..1024).step_by(4) {
        put(&mut bytes, at, &NONE);
    }
    for (i, (name, kind, child)) in [
        ("Root Entry", 5, [1, 0, 0, 0]),
        ("Store", 1, [2, 0, 0, 0]),
        ("EncryptedPackage", 2, NONE),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 1024 + i * 128;
        for (j, c) in name.encode_utf16().enumerate() {
            put(&mut bytes, at + 2 * j, &c.to_le_bytes());
        }
        put(
            &mut bytes,
            at + 64,
            &[2 * (name.len() as u8 + 1), 0, kind, 1],
        );
        put(&mut bytes, at + 68, &NONE);
        put(&mut bytes, at + 72, &NONE);
        put(&mut bytes, at + 76, &child);
        put(&mut bytes, at + 116, if kind == 1 { &[0; 4] } else { &END });
    }
    bytes.extend_from_slice(&zip);
    std::fs::write(&p, &bytes).unwrap();
    let err = XlsxSource::open(std::fs::File::open(&p).unwrap(), "book.xlsx")
        .err()
        .unwrap();
    assert_eq!(err.to_string(), UNREADABLE);
    // Also when the caller left the file at its end.
    let mut f = std::fs::File::open(&p).unwrap();
    std::io::Seek::seek(&mut f, std::io::SeekFrom::End(0)).unwrap();
    let err = XlsxSource::open(f, "book.xlsx").err().unwrap();
    assert_eq!(err.to_string(), UNREADABLE);
}

/// D2: `immutable=1` would ignore a hot rollback journal: refused like a
/// `-wal`. An empty one is fine.
#[test]
fn sqlite_with_hot_journal_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("j.db");
    {
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch("CREATE TABLE t (a INTEGER); INSERT INTO t VALUES (1);")
            .unwrap();
    }
    std::fs::write(dir.path().join("j.db-journal"), b"pending").unwrap();
    let err = match SqliteSource::open(&p) {
        Err(e) => e,
        Ok(_) => panic!("a database with a -journal file must refuse"),
    };
    assert_eq!(
        err.to_string(),
        "j.db: the database has an unfinished transaction (a -journal file); open and close it in SQLite first"
    );
    std::fs::write(dir.path().join("j.db-journal"), b"").unwrap();
    assert!(SqliteSource::open(&p).is_ok());
}

/// I7: with SQLite's double-quoted-string fallback on, an unknown
/// `"column"` would be read as a string literal. It is off.
#[test]
fn open_ro_has_no_double_quoted_strings() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = csv_src(b"a,b\nx,y\n", "t.csv");
    let info = build(&mut src, dir.path()).unwrap();
    let c = open_ro(&info.path).unwrap();
    assert!(c
        .query_row("SELECT \"nosuchcol\" FROM t", [], |r| r.get::<_, String>(0))
        .is_err());
    assert!(c
        .query_row("SELECT \"a\" FROM t", [], |r| r.get::<_, String>(0))
        .is_ok());
}

/// R-22: decimal commas only in `;`/tab files; English thousands in a
/// comma CSV, or an all-`1,234`-shaped column anywhere, stay TEXT.
#[test]
fn decimal_comma_only_where_unambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = csv_src(b"a,b\nx,\"1,234\"\ny,\"45,000\"\nz,\"12,500\"\n", "en.csv");
    let info = build(&mut src, dir.path()).unwrap();
    assert_eq!(col_types(&info, "en")[1].1, ColType::Text);
    let c = open_ro(&info.path).unwrap();
    let v: String = c
        .query_row("SELECT b FROM en WHERE a = 'y'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, "45,000");
    // `;`: the Danish forms are REAL ...
    let mut src = csv_src("a;b\nx;12,50\ny;1.234,50\n".as_bytes(), "da.csv");
    let info = build(&mut src, &dir.path().join("da")).unwrap();
    assert_eq!(col_types(&info, "da")[1].1, ColType::Real);
    let c = open_ro(&info.path).unwrap();
    let got: Vec<f64> = c
        .prepare("SELECT b FROM da ORDER BY _rowid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(got, vec![12.5, 1234.5]);
    // ... but a column of only `1,234` shapes is ambiguous: TEXT.
    let mut src = csv_src("a;b\nx;1,234\ny;-45,000\n".as_bytes(), "amb.csv");
    let info = build(&mut src, &dir.path().join("amb")).unwrap();
    assert_eq!(col_types(&info, "amb")[1].1, ColType::Text);
}

/// Plan 45 S1: `_p_` is the planner's prefix for its own names; a table or
/// column whose name starts with it (any case) is refused at import with a
/// reason, before anything is written.
#[test]
fn reserved_p_prefix_names_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = csv_src(b"id,_p_total\n1,2\n", "t.csv");
    let e = build(&mut src, dir.path()).unwrap_err();
    assert_eq!(
        e.to_string(),
        "t.csv, table t, column _p_total: names starting with _p_ are reserved; rename it"
    );
    let mut src = csv_src(b"id,_P_Sum\n1,2\n", "t.csv");
    assert!(build(&mut src, dir.path()).is_err(), "any case");
    let mut src = VecSource {
        tables: vec![(
            SourceTable {
                name: "_p_orders".into(),
                columns: vec!["id".into()],
            },
            vec![vec![Cell::Int(1)]],
        )],
    };
    let e = build(&mut src, dir.path()).unwrap_err();
    assert_eq!(
        e.to_string(),
        "data, table _p_orders: names starting with _p_ are reserved; rename it"
    );
    assert!(!dir.path().join("ds").join("snapshot.sqlite").exists());
    // Not the prefix: kept.
    let mut src = csv_src(b"id,p_total,x_p_y\n1,2,3\n", "t.csv");
    build(&mut src, dir.path()).unwrap();
}
