//! Plan 45 Task 1: the planner reply types and the SELECT-only SQL validator
//! (R45-1..R45-5, R45-8; coordinator ruling C-G: an allow-listed shape).

use saiife_shield::plan::{parse_reply, SelfCheck, PLAN_SCHEMA};
use saiife_shield::public::PublicValues;
use saiife_shield::schema::{
    Bound, ColType, ColumnClass, ColumnInfo, EntitySpec, KeyJoin, Param, ParamType, Schema,
    TableInfo,
};
use saiife_shield::sql::{
    validate, validate_check, validate_opts, EntityFilter, ErrorClass, MethodError, SubQuery,
    ValidateOpts, ValidatedCheck,
};

fn col(name: &str, ty: ColType, class: ColumnClass) -> ColumnInfo {
    ColumnInfo {
        name: name.into(),
        ty,
        class,
        alias: None,
    }
}

/// customers(id, first_name, last_name, city, credit_limit, segment, cpr,
/// email, phone), invoices(id, customer_id, amount, status, issued,
/// discount), payments(id, customer_id, invoice_id, amount, paid); entities
/// customers and invoices.
///
/// R45-13 (owner ruling 2026-11-18): names, `cpr`, `email` and `phone` are
/// Identifier columns. The key and FK columns are classed Sensitive here, so
/// the many tests that output a key as scaffolding keep testing their own
/// rule (G1 key columns, joins, names); [`ident_keys`] classes them
/// Identifier, as plan 43's classifier does for a unique `id` column.
fn schema() -> Schema {
    use ColType::*;
    use ColumnClass::*;
    Schema {
        dataset: "crm".parse().unwrap(),
        tables: vec![
            TableInfo {
                name: "customers".into(),
                alias: None,
                rows: 500,
                columns: vec![
                    col("id", Integer, Sensitive),
                    col("first_name", Text, Identifier),
                    col("last_name", Text, Identifier),
                    col("city", Text, Quasi),
                    col("credit_limit", Real, Sensitive),
                    col("segment", Text, Public),
                    col("cpr", Text, Identifier),
                    col("email", Text, Identifier),
                    col("phone", Text, Identifier),
                ],
            },
            TableInfo {
                name: "invoices".into(),
                alias: None,
                rows: 5000,
                columns: vec![
                    col("id", Integer, Sensitive),
                    col("customer_id", Integer, Sensitive),
                    col("amount", Real, Sensitive),
                    col("status", Text, Public),
                    col("issued", Date, Quasi),
                    col("discount", Real, Sensitive),
                ],
            },
            TableInfo {
                name: "payments".into(),
                alias: None,
                rows: 3000,
                columns: vec![
                    col("id", Integer, Sensitive),
                    col("customer_id", Integer, Sensitive),
                    col("invoice_id", Integer, Sensitive),
                    col("amount", Real, Sensitive),
                    col("paid", Date, Quasi),
                ],
            },
        ],
        entities: vec![
            EntitySpec {
                table: "customers".into(),
                key: "id".into(),
                names: vec!["first_name".into(), "last_name".into()],
                show: vec!["city".into()],
                word: "customer".into(),
                word_da: "kunde".into(),
            },
            EntitySpec {
                table: "invoices".into(),
                key: "id".into(),
                names: vec![],
                show: vec![],
                word: "invoice".into(),
                word_da: "faktura".into(),
            },
        ],
        joins: vec![],
        row_keys: vec![],
    }
}

/// The fixture with its key and FK columns classed Identifier.
fn ident_keys() -> Schema {
    let mut s = schema();
    for t in &mut s.tables {
        for c in &mut t.columns {
            if c.name == "id" || c.name.ends_with("_id") {
                c.class = ColumnClass::Identifier;
            }
        }
    }
    s
}

fn aliased_schema() -> Schema {
    let mut s = schema();
    s.tables[0].alias = Some("clients".into());
    s.tables[0].columns[3].alias = Some("town".into());
    s
}

fn public() -> Vec<PublicValues> {
    vec![
        PublicValues {
            column: "invoices.status".into(),
            passing: vec!["open".into(), "paid".into()],
            total_distinct: 3,
        },
        PublicValues {
            column: "customers.segment".into(),
            passing: vec!["a".into()],
            total_distinct: 2,
        },
    ]
}

fn entity(name: &str) -> Param {
    Param {
        name: name.into(),
        ty: ParamType::Entity {
            table: "customers".into(),
            word: "customer".into(),
        },
        bound: Some(Bound::Keys(vec![4411])),
        display: "Anna Berg (customer #4411)".into(),
        role: None,
    }
}

fn plain(name: &str, ty: ParamType) -> Param {
    Param {
        name: name.into(),
        ty,
        bound: None,
        display: String::new(),
        role: None,
    }
}

fn params() -> Vec<Param> {
    vec![
        entity("p1"),
        plain("p2", ParamType::Amount),
        plain("p3", ParamType::DateRange),
        plain(
            "p4",
            ParamType::Text {
                table: "customers".into(),
                column: "city".into(),
            },
        ),
        plain("p5", ParamType::Date),
        plain("p6", ParamType::Integer),
        plain(
            "p7",
            ParamType::Text {
                table: "customers".into(),
                column: "id".into(),
            },
        ),
        plain("p8", ParamType::DateRange),
    ]
}

/// The draft without the bound entity parameter.
fn no_entity() -> Vec<Param> {
    params().into_iter().skip(1).collect()
}

/// A bound entity parameter must be used by the method, so the draft holds
/// `p1` only when the method names it.
fn ps_for(sql: &str) -> Vec<Param> {
    if sql.contains(":p1") {
        params()
    } else {
        no_entity()
    }
}

fn ok(sql: &str) -> saiife_shield::sql::Validated {
    match validate(sql, &schema(), &public(), &ps_for(sql)) {
        Ok(v) => v,
        Err(e) => panic!("{sql}: refused {e:?}"),
    }
}

fn class_of(sql: &str, schema: &Schema, params: &[Param]) -> ErrorClass {
    match validate(sql, schema, &public(), params) {
        Ok(v) => panic!("{sql}: accepted as {}", v.sql),
        Err(e) => e.class,
    }
}

fn refused(sql: &str) -> ErrorClass {
    class_of(sql, &schema(), &ps_for(sql))
}

/// The rendered SQL must prepare against a real SQLite database holding the
/// snapshot names.
fn prepares(sql: &str) {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE customers(id INTEGER, first_name TEXT, last_name TEXT, city TEXT, \
         credit_limit REAL, segment TEXT, cpr TEXT, email TEXT, phone TEXT);\
         CREATE TABLE invoices(id INTEGER, customer_id INTEGER, amount REAL, status TEXT, \
         issued TEXT, discount REAL);\
         CREATE TABLE payments(id INTEGER, customer_id INTEGER, invoice_id INTEGER, \
         amount REAL, paid TEXT);",
    )
    .unwrap();
    let r = db.prepare(sql).map(|_| ());
    if let Err(e) = r {
        panic!("{sql}: does not prepare: {e}");
    }
}

const BALANCE: &str = "SELECT SUM(i.amount) AS owed, c.credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";

const J: &str = "FROM invoices i JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1";

#[test]
fn accepts_balance_method() {
    let v = ok(BALANCE);
    assert_eq!(v.cloud_sql, BALANCE);
    assert_eq!(v.params_used, vec!["p1".to_string()]);
    assert_eq!(v.entity_params, vec!["p1".to_string()]);
    assert_eq!(v.aggregates_nullable, vec![0]);
    assert_eq!(v.sql, v.ast.to_string());
    assert!(v.sql.contains(":p1"), "{}", v.sql);
    assert!(v.sql.contains("'open'"), "{}", v.sql);
    prepares(&v.sql);
    // COUNT is not a nullable aggregate.
    let v = ok(&format!("SELECT COUNT(*) AS n, MAX(i.amount) AS top {J}"));
    assert_eq!(v.aggregates_nullable, vec![1]);
}

/// Plan 48 T1: the template is parsed against the method's output names
/// before the preview, so they come from the validated method itself.
#[test]
fn output_columns_are_the_written_names() {
    let v = ok(BALANCE);
    assert_eq!(v.output_columns(), ["owed", "credit_limit"]);
    let v = ok(&format!("SELECT COUNT(*) AS n, MAX(i.amount) AS top {J}"));
    assert_eq!(v.output_columns(), ["n", "top"]);
    let v = ok(
        "WITH t AS (SELECT i.customer_id, SUM(i.amount) AS total FROM invoices i \
                GROUP BY i.customer_id) SELECT SUM(t.total) AS s FROM t \
                JOIN customers c ON c.id = t.customer_id WHERE c.id = :p1",
    );
    assert_eq!(v.output_columns(), ["s"]);
    // Aliased schema: the cloud name the planner wrote.
    let v = validate(
        "SELECT town FROM clients",
        &aliased_schema(),
        &public(),
        &no_entity(),
    )
    .unwrap();
    assert_eq!(v.output_columns(), ["town"]);
}

#[test]
fn entity_filters_and_count_only() {
    let v = ok(BALANCE);
    assert_eq!(
        v.entity_filters,
        vec![EntityFilter {
            param: "p1".into(),
            table: "customers".into(),
            key: "id".into(),
            linked: vec![("invoices".into(), "customer_id".into())],
        }]
    );
    assert!(!v.count_only);
    // COUNT-only: zero linked rows is a computed 0.
    let v = ok(&format!(
        "SELECT COUNT(*) AS n, COUNT(DISTINCT i.status) AS k {J} AND i.status = 'open'"
    ));
    assert!(v.count_only);
    assert!(v.aggregates_nullable.is_empty());
    assert_eq!(v.entity_filters[0].linked.len(), 1);
    // A grouping column beside COUNT keeps count_only.
    let v = ok(&format!(
        "SELECT i.status, COUNT(*) AS n {J} GROUP BY i.status"
    ));
    assert!(v.count_only);
    // Arithmetic over COUNTs, a plain list or a bare pinned column is not
    // count-only.
    for sql in [
        format!("SELECT COUNT(*) - COUNT(DISTINCT i.status) AS r {J}"),
        format!("SELECT i.amount {J}"),
        format!("SELECT COUNT(*) AS n, c.credit_limit {J}"),
    ] {
        assert!(!ok(&sql).count_only, "{sql}");
    }
    // Linked through a CTE column: the origin is invoices.customer_id.
    let v = ok(
        "WITH t AS (SELECT k.customer_id AS cid, SUM(k.amount) AS s FROM invoices k \
         GROUP BY k.customer_id) \
         SELECT t.s FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1",
    );
    assert_eq!(
        v.entity_filters[0].linked,
        vec![("invoices".to_string(), "customer_id".to_string())]
    );
    prepares(&v.sql);
    // Pinned on the entity table alone: nothing linked; no entity, no filter.
    let v = ok("SELECT c.city FROM customers c WHERE c.id = :p1");
    assert!(v.entity_filters[0].linked.is_empty());
    assert!(ok("SELECT COUNT(*) AS n FROM invoices i")
        .entity_filters
        .is_empty());
}

#[test]
fn legitimate_methods_pass() {
    for sql in [
        BALANCE.to_string(),
        // Sum of a customer's invoices in Q3.
        format!("SELECT SUM(i.amount) AS total {J} AND i.issued >= :p3_from AND i.issued < :p3_to"),
        // Count of open invoices.
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = 'open'".to_string(),
        // A top-10 list.
        "SELECT c.id, c.city, SUM(i.amount) AS total FROM invoices i JOIN customers c \
         ON c.id = i.customer_id GROUP BY c.id, c.city ORDER BY total DESC LIMIT 10"
            .to_string(),
        // Per-month grouping.
        "SELECT strftime('%Y-%m', i.issued) AS month, COUNT(*) AS n FROM invoices i \
         GROUP BY month ORDER BY month"
            .to_string(),
        "SELECT date(i.issued, 'start of month') AS m, SUM(i.amount) AS s FROM invoices i \
         WHERE date(i.issued) >= '2026-01-01' GROUP BY date(i.issued, 'start of month')"
            .to_string(),
        // HAVING.
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city HAVING COUNT(*) > 2"
            .to_string(),
        "SELECT DISTINCT c.city FROM customers c WHERE c.city IN (:p4) ORDER BY c.city".to_string(),
        "SELECT i.id, i.amount FROM invoices i WHERE i.amount >= 90 AND i.amount < -1.5 \
         AND i.status IN ('open', 'paid') AND i.issued <> :p5 ORDER BY i.amount LIMIT 5"
            .to_string(),
        format!("SELECT SUM(i.amount) / COUNT(*) AS mean, AVG(DISTINCT i.amount) AS a {J}"),
    ] {
        let v = ok(&sql);
        prepares(&v.sql);
    }
}

#[test]
fn wide_method_renders_and_prepares() {
    let sql = "WITH big AS (SELECT i.customer_id AS cid, SUM(i.amount) AS total \
         FROM invoices i WHERE i.issued >= :p3_from AND i.issued < :p3_to \
         GROUP BY i.customer_id HAVING SUM(i.amount) > :p2) \
         SELECT c.city, COUNT(DISTINCT c.id) AS n, AVG(b.total) AS avg_total, \
         MAX(b.total) AS top, MIN(b.total) AS low \
         FROM customers c JOIN big b ON b.cid = c.id \
         WHERE c.city = :p4 GROUP BY c.city ORDER BY n DESC LIMIT 10";
    let v = ok(sql);
    assert_eq!(v.params_used, vec!["p3", "p2", "p4"]);
    assert!(v.entity_params.is_empty());
    assert_eq!(v.aggregates_nullable, vec![2, 3, 4]);
    prepares(&v.sql);
}

#[test]
fn aliases_map_back() {
    let s = aliased_schema();
    let v = validate(
        "SELECT c.town, COUNT(*) AS n FROM clients c GROUP BY c.town",
        &s,
        &public(),
        &no_entity(),
    )
    .unwrap();
    assert!(v.sql.contains("customers"), "{}", v.sql);
    assert!(v.sql.contains("\"city\""), "{}", v.sql);
    assert!(!v.sql.contains("clients c"), "{}", v.sql);
    prepares(&v.sql);
    // Unqualified, the table name stays the reference name.
    let v = validate(
        "SELECT clients.town FROM clients WHERE clients.id = :p1",
        &s,
        &public(),
        &params(),
    )
    .unwrap();
    assert!(v.sql.contains("customers"), "{}", v.sql);
    assert_eq!(v.entity_params, vec!["p1"]);
    prepares(&v.sql);
    // The output column keeps the cloud name the planner wrote.
    let v = validate("SELECT town FROM clients", &s, &public(), &no_entity()).unwrap();
    assert!(v.sql.contains("AS \"town\""), "{}", v.sql);
    prepares(&v.sql);
    // The snapshot names are not the cloud's names.
    assert_eq!(
        class_of("SELECT c.city FROM clients c", &s, &no_entity()),
        ErrorClass::UnknownColumn
    );
    let e = validate("SELECT id FROM customers", &s, &public(), &no_entity()).unwrap_err();
    assert_eq!(e.class, ErrorClass::UnknownTable);
    assert_eq!(e.detail.as_deref(), Some("customers"));
}

#[test]
fn refuses_by_class() {
    use ErrorClass::*;
    // Four joins without fan-out: two per-customer CTEs, each with a join.
    let four_joins = "WITH inv AS (SELECT i.customer_id AS cid, SUM(i.amount) AS s \
        FROM invoices i JOIN customers x ON x.id = i.customer_id GROUP BY i.customer_id), \
        pay AS (SELECT p.customer_id AS cid, SUM(p.amount) AS s FROM payments p \
        JOIN customers y ON y.id = p.customer_id GROUP BY p.customer_id) \
        SELECT c.id FROM customers c JOIN inv ON inv.cid = c.id JOIN pay ON pay.cid = c.id";
    prepares(&ok(four_joins).sql);
    // Joins count across the CTEs and the outer block.
    let cte_joins = four_joins.replace(
        "JOIN pay ON pay.cid = c.id",
        "JOIN pay ON pay.cid = c.id JOIN payments q ON q.customer_id = c.id",
    );
    let five_joins = "SELECT c.id FROM customers c JOIN invoices a ON a.customer_id = c.id \
        JOIN invoices b ON b.customer_id = c.id JOIN invoices d ON d.customer_id = c.id \
        JOIN invoices e ON e.customer_id = c.id JOIN invoices f ON f.customer_id = c.id";
    let wide: Vec<String> = (0..33).map(|i| format!("c.id AS x{i}")).collect();
    let wide = format!("SELECT {} FROM customers c", wide.join(", "));
    let cases: Vec<(&str, ErrorClass)> = vec![
        ("PRAGMA x", NotSelect),
        ("ATTACH DATABASE 'x.db' AS x", NotSelect),
        ("DELETE FROM customers", NotSelect),
        (
            "SELECT c.id FROM customers c; SELECT c.id FROM customers c",
            MultipleStatements,
        ),
        ("SELEC id FROM customers", Syntax),
        ("", Syntax),
        ("SELECT * FROM sqlite_master", UnknownTable),
        ("SELECT load_extension('x')", FunctionNotAllowed),
        ("SELECT random() AS r FROM customers c", FunctionNotAllowed),
        (
            "SELECT SUM(i.amount) OVER () AS s FROM invoices i",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.id FROM customers c UNION SELECT i.id FROM invoices i",
            ConstructNotAllowed,
        ),
        ("SELECT * FROM customers", ConstructNotAllowed),
        ("SELECT c.* FROM customers c", ConstructNotAllowed),
        (
            "SELECT c.id FROM customers c, invoices i",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.id FROM customers c CROSS JOIN invoices i",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.id FROM customers c LIMIT :p2",
            ConstructNotAllowed,
        ),
        (
            "SELECT (SELECT 1) AS x FROM customers c",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.id FROM customers c WHERE c.city LIKE 'A%'",
            ConstructNotAllowed,
        ),
        (
            "WITH RECURSIVE r AS (SELECT c.id AS n FROM customers c) SELECT r.n FROM r",
            ConstructNotAllowed,
        ),
        (
            "SELECT CAST(c.id AS INTEGER) AS b FROM customers c",
            ConstructNotAllowed,
        ),
        // No subqueries anywhere (they were depth-capped; now refused).
        (
            "SELECT c.id FROM customers c WHERE c.id IN (SELECT a.customer_id FROM invoices a)",
            ConstructNotAllowed,
        ),
        (
            "SELECT t.n FROM (SELECT COUNT(*) AS n FROM invoices i) t",
            ConstructNotAllowed,
        ),
        ("SELECT COUNT(*) AS n", ConstructNotAllowed),
        (five_joins, TooManyJoins),
        (&cte_joins, TooManyJoins),
        (&wide, TooManyColumns),
        (
            "SELECT i.id FROM invoices i WHERE i.status = 'disputed'",
            LiteralNotAllowed,
        ),
        (
            "SELECT c.id FROM customers c WHERE c.last_name = 'Berg'",
            LiteralNotAllowed,
        ),
        ("SELECT 'Berg' AS n FROM customers c", LiteralNotAllowed),
        (
            "SELECT c.id FROM customers c WHERE c.first_name = :p1",
            ParamMisuse,
        ),
        ("SELECT c.id FROM customers c WHERE c.id = :p9", ParamMisuse),
        ("SELECT c.id FROM customers c WHERE c.id > :p1", ParamMisuse),
        ("SELECT :p2 AS x FROM customers c", ParamMisuse),
        ("SELECT c.id FROM customers c WHERE c.id = ?", ParamMisuse),
        (
            "SELECT i.id FROM invoices i WHERE i.issued >= :p2",
            ErrorClass::ParamType,
        ),
        (
            "SELECT i.id FROM invoices i WHERE i.amount > :p5",
            ErrorClass::ParamType,
        ),
        (
            "SELECT c.id FROM customers c WHERE c.segment = :p4",
            ErrorClass::ParamType,
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(refused(sql), want, "{sql}");
    }
    // A key with two candidates is not a stage-1 pick.
    let mut ps = params();
    ps[0].bound = Some(Bound::Keys(vec![1, 2]));
    assert_eq!(
        class_of(
            "SELECT c.city FROM customers c WHERE c.id = :p1",
            &schema(),
            &ps
        ),
        ErrorClass::ParamMisuse
    );
    // IN (:pN) on the key is the other allowed form.
    let v = ok("SELECT c.city FROM customers c WHERE c.id IN (:p1)");
    assert_eq!(v.entity_params, vec!["p1"]);
    let v = ok("SELECT c.city FROM customers c WHERE :p1 = c.id");
    assert_eq!(v.entity_params, vec!["p1"]);
}

/// Ruling C-G: masking routes are refused by the grammar, entity or not.
#[test]
fn grammar_refuses_masking_routes() {
    use ErrorClass::*;
    let n = "FROM invoices i";
    let cases: Vec<(String, ErrorClass)> = vec![
        // The rework spec's list.
        (
            format!("SELECT SUM(CASE WHEN c.id = :p1 THEN i.amount ELSE 0 END) AS x {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT CASE WHEN SUM(i.amount) > 0 THEN SUM(i.amount) ELSE 0 END AS x {J}"),
            ConstructNotAllowed,
        ),
        (
            "SELECT SUM(COALESCE(i.amount, 0)) AS owed FROM customers c LEFT JOIN invoices i \
             ON i.customer_id = c.id WHERE c.id = :p1"
                .to_string(),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT SUM(COALESCE(i.amount, 0)) AS owed {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT SUM(i.amount) NOT IN (SELECT k.amount FROM invoices k) AS x {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT 0 AS owed, COUNT(*) AS n {J}"),
            LiteralNotAllowed,
        ),
        (format!("SELECT COUNT(*) + 0 AS n {J}"), LiteralNotAllowed),
        (
            format!("SELECT i.amount IN (SUM(i.amount), 1) AS x {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.amount IN (SUM(i.amount), 1)"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.amount BETWEEN 1 AND 5"),
            ConstructNotAllowed,
        ),
        (
            "SELECT SUM(i.amount) AS x FROM invoices i JOIN customers c ON 1 = 1 \
             WHERE c.id = :p1"
                .to_string(),
            ConstructNotAllowed,
        ),
        (
            "SELECT SUM(i.amount) AS x FROM invoices i JOIN customers c ON c.id = i.amount \
             WHERE c.id = :p1"
                .to_string(),
            ConstructNotAllowed,
        ),
        (
            "WITH t AS (SELECT 0 AS z FROM invoices i) SELECT t.z FROM t".to_string(),
            LiteralNotAllowed,
        ),
        (
            "WITH t AS (SELECT i.customer_id AS cid, 0 AS z FROM invoices i \
             GROUP BY i.customer_id) \
             SELECT t.z FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1"
                .to_string(),
            LiteralNotAllowed,
        ),
        // Controller addendum (c).
        (
            format!("SELECT COUNT(*) * 0 + 1000 AS n {J}"),
            LiteralNotAllowed,
        ),
        (
            format!("SELECT julianday(i.issued) + COUNT(*) AS n {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT (1 IN (SUM(i.amount), 1)) + COUNT(*) AS n {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT SUM(c.id - c.id) AS n {J}"),
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.id \
             WHERE c.id = :p1"
                .to_string(),
            ConstructNotAllowed,
        ),
        // The old masking forms: each is outside the grammar now.
        (
            format!("SELECT COALESCE(SUM(i.amount), 0) AS owed {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT TOTAL(i.amount) AS owed {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT IFNULL(MAX(i.amount), 0) AS top {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT NULLIF(SUM(i.amount), 0) AS owed {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT IIF(SUM(i.amount) IS NULL, 0, 1) AS x {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT SUM(i.amount) IS NULL AS x {J}"),
            ConstructNotAllowed,
        ),
        // Ruling F-k: `IS [NOT] NULL` only as a WHERE conjunct on a plain
        // non-key column (see `is_null_where_conjunct`).
        (
            format!("SELECT COUNT(*) AS n {J} HAVING SUM(i.amount) IS NOT NULL"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT SUM(i.amount) AND 0 AS x {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT CASE SUM(i.amount) WHEN 0 THEN 0 ELSE 1 END AS x {J}"),
            ConstructNotAllowed,
        ),
        (format!("SELECT 1 + 2 AS owed {J}"), LiteralNotAllowed),
        (
            format!("SELECT -SUM(i.amount) AS owed {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT SUM(i.amount) % 2 AS owed {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT SUM(i.amount) + i.amount AS owed {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT SUM(SUM(i.amount)) AS owed {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT MAX(i.amount, 0) AS owed {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT SUM(date(i.issued)) AS owed {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT strftime('%Y', 'now') AS y {J}"),
            LiteralNotAllowed,
        ),
        (
            format!("SELECT date(i.amount) AS y {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} OR i.status = 'open'"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.amount > i.id"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND 1 = 1"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.amount NOT IN (1, 2)"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.amount = NULL"),
            LiteralNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.issued >= date(:p5)"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} HAVING i.amount > 1"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} HAVING COUNT(*) > 1 OR COUNT(*) < 1"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {n} WHERE i.status IN ()"),
            ConstructNotAllowed,
        ),
    ];
    for (sql, want) in &cases {
        assert_eq!(refused(sql), *want, "{sql}");
    }
    // Refused with or without an entity parameter.
    for sql in [
        format!("SELECT COALESCE(SUM(i.amount), 0) AS s {n}"),
        format!("SELECT 0 AS owed, COUNT(*) AS n {n}"),
        "SELECT COUNT(*) AS n FROM invoices i JOIN invoices k ON 1 = 1".to_string(),
    ] {
        assert!(
            validate(&sql, &schema(), &public(), &no_entity()).is_err(),
            "{sql}"
        );
    }
}

#[test]
fn joins_only_on_declared_key_pairs() {
    // The pair is customers.id <-> <word>_<key> = customer_id in another
    // table, checked by column origin, not by qualifier.
    for sql in [
        "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id = c.id",
        "SELECT c.id FROM invoices i JOIN customers c ON (c.id = i.customer_id) \
         AND i.customer_id = c.id",
    ] {
        prepares(&ok(sql).sql);
    }
    use ErrorClass::*;
    for sql in [
        "SELECT c.id FROM customers c JOIN invoices i ON i.id = c.id",
        "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id = c.credit_limit",
        "SELECT c.id FROM customers c JOIN customers k ON k.id = c.id",
        "SELECT i.id FROM invoices i JOIN invoices k ON k.customer_id = i.customer_id",
        "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id = c.id AND 1 = 1",
        "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id = c.id \
         AND i.status = 'open'",
        "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id > c.id",
        "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id = c.id \
         OR i.customer_id = c.id",
        // The ON must link the joined source to one before it.
        "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id = c.id \
         JOIN invoices k ON i.customer_id = c.id",
        "SELECT c.id FROM customers c LEFT JOIN invoices i ON i.customer_id = c.id",
        "SELECT c.id FROM customers c JOIN invoices i USING (id)",
        "SELECT c.id FROM customers c NATURAL JOIN invoices i",
    ] {
        assert_eq!(refused(sql), ConstructNotAllowed, "{sql}");
    }
    // Addendum (b): a CTE column joins only when it is a plain (grouped)
    // column, and its origin decides.
    for sql in [
        // An aggregate column is not a key.
        "WITH t AS (SELECT k.customer_id AS cid, COUNT(*) AS n FROM invoices k \
         GROUP BY k.customer_id) \
         SELECT c.id FROM customers c JOIN t ON t.n = c.id",
        // A plain column whose origin is not the FK, renamed to look like one.
        "WITH t AS (SELECT k.id AS customer_id FROM invoices k) \
         SELECT c.id FROM customers c JOIN t ON t.customer_id = c.id",
        // A date expression is not a key.
        "WITH t AS (SELECT date(k.issued) AS d FROM invoices k GROUP BY date(k.issued)) \
         SELECT c.id FROM customers c JOIN t ON t.d = c.id",
    ] {
        assert_eq!(refused(sql), ConstructNotAllowed, "{sql}");
    }
    let v = ok("WITH t AS (SELECT k.customer_id AS cid FROM invoices k) \
         SELECT c.id FROM customers c JOIN t ON t.cid = c.id");
    prepares(&v.sql);
}

#[test]
fn bare_columns_only_grouped_or_pinned() {
    use ErrorClass::*;
    // Addendum (a): a plain column in an aggregating block must be grouped,
    // except a column of the entity table pinned by `key = :pN` in the
    // outermost block.
    for sql in [
        // Sums all invoices for an arbitrary cid.
        "WITH t AS (SELECT k.customer_id AS cid, SUM(k.amount) AS s FROM invoices k) \
         SELECT t.s FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1",
        "SELECT c.city, COUNT(*) AS n FROM customers c",
        "SELECT i.amount, SUM(i.amount) AS s FROM invoices i GROUP BY i.status",
        // A column of the joined (non-pinned) table.
        "SELECT SUM(i.amount) AS s, i.status FROM invoices i JOIN customers c \
         ON c.id = i.customer_id WHERE c.id = :p1",
        // An aggregate only in ORDER BY or HAVING makes the block aggregating.
        "SELECT c.city, COUNT(*) AS n FROM customers c ORDER BY COUNT(*)",
        "SELECT c.city FROM customers c HAVING COUNT(*) > 1",
        // A date expression is grouped only as written.
        "SELECT strftime('%Y', i.issued) AS y, COUNT(*) AS n FROM invoices i \
         GROUP BY i.issued",
    ] {
        assert_eq!(refused(sql), ConstructNotAllowed, "{sql}");
    }
    for sql in [
        BALANCE,
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city",
        "SELECT c.credit_limit, c.city, COUNT(i.amount) AS n FROM invoices i JOIN customers c \
         ON c.id = i.customer_id WHERE c.id = :p1",
        "SELECT c.city FROM customers c GROUP BY c.city",
    ] {
        prepares(&ok(sql).sql);
    }
}

#[test]
fn entity_param_positions() {
    use ErrorClass::*;
    for (sql, want) in [
        // Only in the outermost WHERE.
        (
            "WITH t AS (SELECT c.id AS id FROM customers c WHERE c.id = :p1) \
             SELECT t.id FROM t",
            ParamMisuse,
        ),
        (
            "SELECT c.id, COUNT(*) AS n FROM customers c GROUP BY c.id HAVING COUNT(*) = :p1",
            ParamMisuse,
        ),
        // Through a CTE column, even one that came from the key.
        (
            "WITH t AS (SELECT c.id AS id FROM customers c) SELECT t.id FROM t \
             WHERE t.id = :p1",
            ParamMisuse,
        ),
        // A list of keys is not one pick.
        (
            "SELECT c.city FROM customers c WHERE c.id IN (:p1, :p1)",
            ParamMisuse,
        ),
        (
            "SELECT i.id FROM invoices i WHERE i.customer_id = :p1",
            ParamMisuse,
        ),
        (
            "SELECT SUM(i.amount) AS x FROM invoices i JOIN customers c \
             ON c.id = i.customer_id AND c.id = :p1",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.id = :p1 AS x FROM customers c",
            ConstructNotAllowed,
        ),
        (
            "SELECT SUM(i.amount) AS x FROM invoices i JOIN customers c \
             ON c.id = i.customer_id WHERE NOT (c.id = :p1)",
            ConstructNotAllowed,
        ),
    ] {
        assert_eq!(refused(sql), want, "{sql}");
    }
    // A bound entity the method does not use is a method that ignores the
    // question's subject.
    assert_eq!(
        class_of(
            "SELECT SUM(i.amount) AS s FROM invoices i",
            &schema(),
            &params()
        ),
        ParamMisuse
    );
    // Unbound, it is not required.
    let mut ps = params();
    ps[0].bound = None;
    assert!(validate(
        "SELECT SUM(i.amount) AS s FROM invoices i",
        &schema(),
        &public(),
        &ps
    )
    .is_ok());
    let v = ok(&format!(
        "SELECT SUM(i.amount) AS x {J} AND i.status = 'open' AND (c.id = :p1)"
    ));
    assert_eq!(v.entity_params, vec!["p1"]);
    prepares(&v.sql);
}

#[test]
fn escape_attempts_refused() {
    use ErrorClass::*;
    let s = schema();
    let ps = params();
    let cases: Vec<(&str, ErrorClass)> = vec![
        ("SELECT m.name FROM sqlite_master m", UnknownTable),
        ("SELECT m.sql FROM sqlite_schema m", UnknownTable),
        ("SELECT c.id FROM main.customers c", UnknownTable),
        ("SELECT c.id FROM temp.customers c", UnknownTable),
        (
            "SELECT p.name FROM pragma_table_info('customers') p",
            ConstructNotAllowed,
        ),
        // A CTE shadowing a real table (any case) is refused.
        (
            "WITH customers AS (SELECT i.amount AS id FROM invoices i) \
             SELECT c.id FROM customers c",
            ConstructNotAllowed,
        ),
        (
            "WITH Invoices AS (SELECT c.id AS id FROM customers c) \
             SELECT x.id FROM Invoices x",
            ConstructNotAllowed,
        ),
        // A quoted identifier that is not a schema name (SQLite would read it as text).
        ("SELECT \"Berg\" AS n FROM customers c", UnknownColumn),
        ("SELECT c.id FROM \"Customers\" c", UnknownTable),
        ("SELECT c.id FROM \"customers \" c", UnknownTable),
        // An alias used with a column not in that table.
        ("SELECT c.issued FROM customers AS c", UnknownColumn),
        ("SELECT c.amount FROM customers AS c", UnknownColumn),
        ("SELECT c.rowid FROM customers AS c", UnknownColumn),
        ("SELECT x.id FROM customers AS c", UnknownTable),
        // Another case.
        ("SELECT c.City FROM customers c", UnknownColumn),
        ("SELECT c.id FROM Customers c", UnknownTable),
        ("SELECT C.id FROM customers c", UnknownTable),
        (
            "SELECT COUNT(*) AS n FROM customers c ORDER BY N",
            UnknownColumn,
        ),
        // Ambiguous bare names and colliding reference names.
        (
            "SELECT id FROM customers c JOIN invoices i ON i.customer_id = c.id",
            UnknownColumn,
        ),
        (
            "SELECT c.id FROM customers c JOIN invoices C ON C.customer_id = c.id",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.id FROM invoices AS customers JOIN customers c ON 1 = 1",
            ConstructNotAllowed,
        ),
        ("SELECT load_extension('/x.so') AS x", FunctionNotAllowed),
        // Plan 50 Review Focus 3: a sub-query reading around the names.
        (
            "SELECT COUNT(*) AS n FROM customers c \
             WHERE EXISTS (SELECT 1 FROM invoices c WHERE c.customer_id = c.id)",
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c WHERE EXISTS \
             (SELECT 1 FROM invoices i WHERE i.customer_id = c.id AND credit_limit > 5)",
            UnknownColumn,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c \
             WHERE EXISTS (SELECT 1 FROM sqlite_master m WHERE m.rootpage = c.id)",
            UnknownTable,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c \
             WHERE EXISTS (SELECT 1 FROM \"Invoices\" i WHERE i.customer_id = c.id)",
            UnknownTable,
        ),
        ("SELECT c.id FROM customers c WHERE c.id = @p1", ParamMisuse),
        ("SELECT c.id FROM customers c WHERE c.id = $p1", ParamMisuse),
        ("SELECT c.id FROM customers c WHERE c.id = :P1", ParamMisuse),
        (
            "SELECT c.id COLLATE nocase AS x FROM customers c",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.city FROM customers c ORDER BY c.city NULLS FIRST",
            ConstructNotAllowed,
        ),
        (
            "SELECT c.city || c.city AS x FROM customers c",
            ConstructNotAllowed,
        ),
        (
            "SELECT \"count\"(c.id) AS x FROM customers c",
            FunctionNotAllowed,
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(class_of(sql, &s, &ps), want, "{sql}");
    }
    // A quoted schema name is still the schema name.
    let v = ok("SELECT \"c\".\"city\" FROM \"customers\" \"c\"");
    prepares(&v.sql);
    // S1: a name the cloud never saw (the snapshot name behind an alias) is a
    // free name: the CTE is accepted and renders under the reserved prefix.
    let a = aliased_schema();
    let v = validate(
        "WITH customers AS (SELECT i.id AS id FROM invoices i) \
         SELECT x.id FROM customers x",
        &a,
        &public(),
        &no_entity(),
    )
    .unwrap();
    assert!(v.sql.contains("\"_p_customers\""), "{}", v.sql);
    prepares(&v.sql);
    // Error details carry only the cloud name, capped.
    let long = "x".repeat(300);
    let e = validate(&format!("SELECT c.id FROM {long} c"), &s, &public(), &ps).unwrap_err();
    assert_eq!(e.class, UnknownTable);
    assert!(e.detail.as_ref().unwrap().chars().count() <= 120);
    let e = validate("SELEC 'Anna Berg'", &s, &public(), &ps).unwrap_err();
    assert_eq!(
        e,
        MethodError {
            class: Syntax,
            detail: None
        }
    );
    let e = validate(
        "SELECT c.id FROM customers c WHERE c.last_name = 'Berg'",
        &s,
        &public(),
        &ps,
    )
    .unwrap_err();
    assert_eq!(e.detail, None);
}

#[test]
fn date_range_params() {
    let v =
        ok("SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p3_from AND i.issued < :p3_to");
    assert_eq!(v.params_used, vec!["p3"]);
    assert!(
        v.sql.contains(":p3_from") && v.sql.contains(":p3_to"),
        "{}",
        v.sql
    );
    prepares(&v.sql);
    ok("SELECT COUNT(*) AS n FROM invoices i WHERE :p3_from <= i.issued AND :p3_to > i.issued");
    ok("SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p5");
    ok(
        "SELECT COUNT(*) AS n FROM invoices i WHERE date(i.issued) >= :p3_from \
        AND date(i.issued) < :p3_to",
    );
    use ErrorClass::*;
    for (sql, want) in [
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p3",
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued <= :p3_to",
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued < :p3_from",
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount >= :p3_from",
            ErrorClass::ParamType,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p5_from",
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p3_until",
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE :p2 = 5",
            ErrorClass::ParamType,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE \
             strftime('%Y-%m', i.issued) >= :p3_from",
            ErrorClass::ParamType,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE \
             strftime('%Y-%m', i.issued) = '2026-07'",
            LiteralNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE \
             date(i.issued, 'localtime') >= :p5",
            LiteralNotAllowed,
        ),
        // Plan 44 M9 / plan 45 final review M7: a date range is never a
        // count threshold.
        (
            "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city \
             HAVING COUNT(*) > :p3_from",
            ErrorClass::ParamType,
        ),
        (
            "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city \
             HAVING COUNT(*) > :p3",
            ParamMisuse,
        ),
    ] {
        assert_eq!(refused(sql), want, "{sql}");
    }
}

#[test]
fn date_range_needs_both_halves() {
    // Plan 45 final review part 3 (ruling F-h): "in Q3 2026" applied as
    // `issued >= :p3_from` alone counts everything after July 1st.
    for sql in [
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p3_from",
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued < :p3_to",
        "SELECT SUM(i.amount) AS total FROM invoices i \
         JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.issued >= :p3_from",
        "WITH t AS (SELECT i.customer_id AS cid, COUNT(*) AS n FROM invoices i \
         WHERE i.issued < :p3_to GROUP BY i.customer_id) SELECT SUM(t.n) AS n FROM t",
    ] {
        let e = validate(sql, &schema(), &public(), &ps_for(sql)).unwrap_err();
        assert_eq!(e.class, ErrorClass::ParamMisuse, "{sql}");
        assert_eq!(e.detail, None, "{sql}");
    }
    // Bound or not: the shape is the method's, not the binding's.
    let mut bound = no_entity();
    bound[1].bound = Some(Bound::DateRange("2026-07-01".into(), "2026-10-01".into()));
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p3_from";
    assert_eq!(class_of(sql, &schema(), &bound), ErrorClass::ParamMisuse);
    // Both halves: ok, in either operand order.
    let sql =
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p3_from AND i.issued < :p3_to";
    let v = validate(sql, &schema(), &public(), &bound).unwrap();
    assert_eq!(v.params_used, vec!["p3"]);
    ok("SELECT COUNT(*) AS n FROM invoices i WHERE :p3_to > i.issued AND :p3_from <= i.issued");
}

#[test]
fn identifier_output_owner_ruling() {
    // R45-13, owner ruling 2026-11-18 + ruling F-j: exact mode never prints
    // a value of an Identifier column.
    use ErrorClass::*;
    let ident = |sql: &str, s: &Schema| {
        let e = validate(sql, s, &public(), &ps_for(sql)).unwrap_err();
        assert_eq!(e.class, IdentifierOutput, "{sql}");
        assert_eq!(e.detail, None, "{sql}");
    };
    for sql in [
        // The owner's cases.
        "SELECT c.cpr FROM customers c",
        "SELECT c.email FROM customers c",
        "SELECT c.phone FROM customers c",
        "SELECT c.cpr FROM customers c WHERE c.id = :p1",
        // Names are Identifier columns too.
        "SELECT c.first_name, c.last_name FROM customers c WHERE c.id = :p1",
        // Through an expression: a function outside the allow-list over one
        // is identifier_output, not function_not_allowed (class precedence).
        "SELECT substr(c.cpr, 1, 6) AS x FROM customers c",
        "SELECT lower(c.email) AS x FROM customers c",
        "SELECT c.cpr || '' AS x FROM customers c",
        "SELECT CASE WHEN c.phone IS NULL THEN 0 ELSE 1 END AS x FROM customers c",
        "SELECT substr(c.cpr, 1, 6) AS x FROM customers c WHERE c.id = :p1",
        // MIN / MAX return one of its values (F-j).
        "SELECT MIN(c.email) AS m FROM customers c",
        "SELECT MAX(c.cpr) AS m FROM customers c WHERE c.city = :p4",
        "SELECT c.city, MAX(c.phone) AS m FROM customers c GROUP BY c.city",
        // GROUP BY it and output it.
        "SELECT c.email, COUNT(*) AS n FROM customers c GROUP BY c.email",
        // Through a CTE column, by origin.
        "WITH t AS (SELECT c.email AS e FROM customers c) SELECT t.e FROM t",
        "WITH t AS (SELECT c.city AS city, MIN(c.phone) AS p FROM customers c \
         GROUP BY c.city) SELECT t.city, t.p FROM t",
        "WITH t AS (SELECT c.cpr AS k, COUNT(*) AS n FROM customers c GROUP BY c.cpr) \
         SELECT t.k, t.n FROM t",
        "WITH t AS (SELECT c.cpr AS k FROM customers c) SELECT MAX(t.k) AS m FROM t",
        // Through an output alias referenced again.
        "SELECT c.email AS contact FROM customers c ORDER BY contact",
    ] {
        ident(sql, &schema());
    }
    // A substr in a CTE is refused there too.
    ident(
        "WITH t AS (SELECT substr(c.cpr, 1, 6) AS d FROM customers c) SELECT COUNT(*) AS n FROM t",
        &schema(),
    );
    // A key classed Identifier (plan 43 does this for a unique `id`): a plain
    // output, and MIN/MAX over it (before G1 would say construct).
    let k = ident_keys();
    for sql in [
        "SELECT c.id FROM customers c",
        "SELECT i.id, i.amount FROM invoices i WHERE i.amount > :p2",
        "SELECT i.customer_id, SUM(i.amount) AS s FROM invoices i GROUP BY i.customer_id",
        "SELECT MIN(c.id) AS m FROM customers c",
        "WITH t AS (SELECT i.customer_id AS cid FROM invoices i GROUP BY i.customer_id) \
         SELECT t.cid FROM t",
    ] {
        ident(sql, &k);
    }
    // Name and literal classes keep their class.
    for (sql, want) in [
        (
            "SELECT COUNT(DISTINCT c.email) + 1 AS x FROM customers c",
            LiteralNotAllowed,
        ),
        ("SELECT c.zzz FROM customers c", UnknownColumn),
    ] {
        assert_eq!(refused(sql), want, "{sql}");
    }
    // Allowed (owner + F-j): COUNT, COUNT DISTINCT, IS [NOT] NULL, WHERE
    // comparisons, GROUP BY without output, joins on an Identifier key.
    for sql in [
        "SELECT COUNT(DISTINCT c.email) AS n FROM customers c",
        "SELECT COUNT(c.phone) AS n FROM customers c",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.phone IS NULL",
        "SELECT c.city, COUNT(*) AS n FROM customers c WHERE c.email IS NOT NULL GROUP BY c.city",
        "SELECT COUNT(*) AS n FROM customers c GROUP BY c.email",
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city, c.cpr",
        "WITH t AS (SELECT c.email AS e, COUNT(*) AS n FROM customers c GROUP BY c.email) \
         SELECT COUNT(*) AS k, MAX(t.n) AS most FROM t",
        "WITH t AS (SELECT c.cpr AS k FROM customers c) SELECT COUNT(DISTINCT t.k) AS n FROM t",
        "SELECT COUNT(*) AS n FROM customers c ORDER BY n",
    ] {
        prepares(&ok(sql).sql);
    }
    // A WHERE comparison with an Identifier column.
    let mut ps = no_entity();
    ps.push(Param {
        name: "p9".into(),
        ty: saiife_shield::schema::ParamType::Text {
            table: "customers".into(),
            column: "email".into(),
        },
        bound: None,
        display: String::new(),
        role: None,
    });
    let sql = "SELECT COUNT(*) AS n FROM customers c WHERE c.email = :p9";
    prepares(&validate(sql, &schema(), &public(), &ps).unwrap().sql);
    for sql in [
        "SELECT SUM(i.amount) AS s FROM invoices i JOIN customers c ON c.id = i.customer_id \
         WHERE c.id = :p1",
        "SELECT COUNT(DISTINCT i.customer_id) AS n FROM invoices i",
        "SELECT c.city, SUM(i.amount) AS s FROM invoices i JOIN customers c \
         ON c.id = i.customer_id GROUP BY c.id, c.city ORDER BY s DESC LIMIT 5",
    ] {
        match validate(sql, &k, &public(), &ps_for(sql)) {
            Ok(v) => prepares(&v.sql),
            Err(e) => panic!("{sql}: refused {e:?}"),
        }
    }
    // The class: its name, the planner list, the user's reason (verbatim).
    assert_eq!(IdentifierOutput.as_str(), "identifier_output");
    assert_eq!(
        IdentifierOutput.user_reason(),
        Some("Data Shield doesn't show ID numbers. Revealing one needs a touch on your key.")
    );
    assert_eq!(
        saiife_shield::sql::IDENTIFIER_OUTPUT_REASON,
        IdentifierOutput.user_reason().unwrap()
    );
    assert_eq!(ConstructNotAllowed.user_reason(), None);
    assert!(saiife_shield::firewall::PLANNER_ERROR_CLASSES.contains(&"identifier_output"));
    // A self-check side is held to the same rule.
    let c = saiife_shield::plan::SelfCheck::Equal {
        a: "SELECT MAX(c.cpr) AS m FROM customers c".into(),
        b: "SELECT MIN(c.cpr) AS m FROM customers c".into(),
    };
    let e = validate_check(&c, &schema(), &public(), &no_entity()).unwrap_err();
    assert_eq!(e.class, IdentifierOutput);
}

#[test]
fn identifier_sums_dates_and_arithmetic() {
    // Final review part 5, item 4 (ruling F-j): SUM / AVG, date / strftime
    // and arithmetic over an Identifier column yield it.
    let mut s = schema();
    for (t, c) in [("customers", "credit_limit"), ("invoices", "issued")] {
        let col = s
            .tables
            .iter_mut()
            .find(|x| x.name == t)
            .and_then(|x| x.columns.iter_mut().find(|y| y.name == c))
            .unwrap();
        col.class = ColumnClass::Identifier;
    }
    for sql in [
        "SELECT SUM(c.credit_limit) AS s FROM customers c",
        "SELECT AVG(c.credit_limit) AS a FROM customers c",
        "SELECT c.city, SUM(c.credit_limit) AS s FROM customers c GROUP BY c.city",
        "SELECT date(i.issued) AS d FROM invoices i",
        "SELECT date(i.issued, 'start of month') AS d FROM invoices i",
        "SELECT strftime('%Y', i.issued) AS y FROM invoices i",
        "SELECT strftime('%Y-%m', i.issued) AS m, COUNT(*) AS n FROM invoices i \
         GROUP BY strftime('%Y-%m', i.issued)",
        "SELECT SUM(c.credit_limit) - COUNT(*) AS x FROM customers c",
        "SELECT SUM(c.credit_limit) / COUNT(*) AS x FROM customers c",
        "SELECT COUNT(*) * AVG(c.credit_limit) AS x FROM customers c",
        "WITH t AS (SELECT c.city AS city, SUM(c.credit_limit) AS s FROM customers c \
         GROUP BY c.city) SELECT t.city, t.s FROM t",
        "WITH t AS (SELECT date(i.issued) AS d FROM invoices i GROUP BY date(i.issued)) \
         SELECT t.d FROM t",
    ] {
        let e = validate(sql, &s, &public(), &ps_for(sql)).unwrap_err();
        assert_eq!(e.class, ErrorClass::IdentifierOutput, "{sql}");
    }
    // Red-team F-2: a range filter on an Identifier is a bisection; an
    // Identifier DATE takes no ISO literal either.
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= '2026-01-01'";
    let e = validate(sql, &s, &public(), &ps_for(sql)).unwrap_err();
    assert_eq!(e.class, ErrorClass::IdentifierOutput, "{sql}");
    // Counting them, or grouping by them without output: allowed.
    for sql in [
        "SELECT COUNT(DISTINCT c.credit_limit) AS n FROM customers c",
        "SELECT COUNT(*) AS n FROM invoices i GROUP BY strftime('%Y', i.issued)",
    ] {
        match validate(sql, &s, &public(), &ps_for(sql)) {
            Ok(v) => prepares(&v.sql),
            Err(e) => panic!("{sql}: refused {e:?}"),
        }
    }
}

#[test]
fn is_null_where_conjunct() {
    // Ruling F-k: `t.c IS [NOT] NULL` on a plain column, WHERE only
    // ("customers without a phone").
    for sql in [
        "SELECT COUNT(*) AS n FROM customers c WHERE c.phone IS NULL",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.phone IS NOT NULL",
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount IS NOT NULL AND i.status = 'open'",
        "SELECT COUNT(*) AS n FROM customers c WHERE (c.email IS NULL) AND c.city = :p4",
        "WITH t AS (SELECT c.city AS city, COUNT(*) AS n FROM customers c \
         WHERE c.phone IS NULL GROUP BY c.city) SELECT t.city, t.n FROM t",
        "SELECT SUM(i.amount) AS s FROM invoices i JOIN customers c ON c.id = i.customer_id \
         WHERE c.id = :p1 AND i.issued IS NULL",
    ] {
        let v = ok(sql);
        assert!(
            v.sql.contains(" IS NULL") || v.sql.contains(" IS NOT NULL"),
            "{}",
            v.sql
        );
        prepares(&v.sql);
    }
    use ErrorClass::*;
    for (sql, want) in [
        // A key / FK column stays structural (G1).
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.customer_id IS NULL",
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c WHERE c.id IS NOT NULL",
            ConstructNotAllowed,
        ),
        // Not a plain column.
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE date(i.issued) IS NULL",
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE :p2 IS NULL",
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE NULL IS NULL",
            LiteralNotAllowed,
        ),
        // Not in HAVING, the SELECT list, an ON, or under NOT / OR.
        (
            "SELECT COUNT(*) AS n FROM invoices i HAVING COUNT(*) IS NOT NULL",
            ConstructNotAllowed,
        ),
        (
            "SELECT i.amount IS NULL AS x FROM invoices i",
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i JOIN customers c \
             ON c.id = i.customer_id AND c.phone IS NULL",
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c WHERE NOT c.phone IS NULL",
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c WHERE c.phone IS NULL OR c.email IS NULL",
            ConstructNotAllowed,
        ),
    ] {
        assert_eq!(refused(sql), want, "{sql}");
    }
}

#[test]
fn checks_validate() {
    let s = schema();
    let ps = params();
    let c = SelfCheck::Equal {
        a: "SELECT COUNT(*) AS n FROM invoices i".into(),
        b: "SELECT COUNT(i.amount) AS n FROM invoices i".into(),
    };
    match validate_check(&c, &s, &public(), &ps).unwrap() {
        ValidatedCheck::Equal { a, b } => {
            assert!(a.sql.contains("COUNT"));
            assert!(b.sql.contains("COUNT"));
        }
        other => panic!("{other:?}"),
    }
    let r = SelfCheck::RowsBetween { min: 1, max: 1 };
    assert_eq!(
        validate_check(&r, &s, &public(), &ps).unwrap(),
        ValidatedCheck::RowsBetween { min: 1, max: 1 }
    );
    let bad = SelfCheck::RowsBetween { min: 2, max: 1 };
    assert!(validate_check(&bad, &s, &public(), &ps).is_err());
    let two = SelfCheck::Equal {
        a: "SELECT COUNT(*) AS n, MAX(i.amount) AS m FROM invoices i".into(),
        b: "SELECT COUNT(*) AS n FROM invoices i".into(),
    };
    assert_eq!(
        validate_check(&two, &s, &public(), &ps).unwrap_err().class,
        ErrorClass::TooManyColumns
    );
    let bad_sql = SelfCheck::Equal {
        a: "SELECT COUNT(*) AS n FROM invoices i".into(),
        b: "SELECT x.n FROM sqlite_master x".into(),
    };
    assert_eq!(
        validate_check(&bad_sql, &s, &public(), &ps)
            .unwrap_err()
            .class,
        ErrorClass::UnknownTable
    );
}

#[test]
fn error_class_names_round_trip() {
    let all = [
        "syntax",
        "not_select",
        "multiple_statements",
        "unknown_table",
        "unknown_column",
        "function_not_allowed",
        "construct_not_allowed",
        "literal_not_allowed",
        "param_misuse",
        "param_type",
        "null_masking",
        "too_many_joins",
        "too_deep",
        "too_many_columns",
        "identifier_output",
        "template_slot",
        "runtime_error",
        "time_cap",
        "memory_cap",
        "step_cap",
        "check_failed",
        "empty_result",
    ];
    for n in all {
        let c = ErrorClass::from_str(n).unwrap_or_else(|| panic!("{n}"));
        assert_eq!(c.as_str(), n);
        assert_eq!(serde_json::to_string(&c).unwrap(), format!("\"{n}\""));
    }
    assert!(ErrorClass::from_str("empty_for_key").is_none());
    let e = MethodError {
        class: ErrorClass::UnknownColumn,
        detail: Some("email".into()),
    };
    let j = serde_json::to_string(&e).unwrap();
    assert_eq!(serde_json::from_str::<MethodError>(&j).unwrap(), e);
}

#[test]
fn parse_reply_schema() {
    let good = r#"{"method":"SELECT 1","template":"{rows()}","checks":[{"kind":"rows_between","min":1,"max":1},{"kind":"equal","a":"SELECT 1","b":"SELECT 1"}],"intent":"count"}"#;
    let r = parse_reply(good).unwrap();
    assert_eq!(r.method, "SELECT 1");
    assert_eq!(r.checks.len(), 2);
    assert_eq!(r.checks[0], SelfCheck::RowsBetween { min: 1, max: 1 });
    assert!(!r.needs_judgment);
    let back = serde_json::to_string(&r).unwrap();
    assert_eq!(parse_reply(&back).unwrap(), r);

    let judgment = r#"{"method":"","template":"","intent":"needs a person","needs_judgment":true}"#;
    let r = parse_reply(judgment).unwrap();
    assert!(r.needs_judgment && r.checks.is_empty());

    let missing_intent = r#"{"method":"SELECT 1","template":"x"}"#;
    assert_eq!(parse_reply(missing_intent).unwrap_err(), ErrorClass::Syntax);
    let extra = r#"{"method":"SELECT 1","template":"x","intent":"i","note":"hi"}"#;
    assert_eq!(parse_reply(extra).unwrap_err(), ErrorClass::Syntax);
    let bad_kind =
        r#"{"method":"SELECT 1","template":"x","intent":"i","checks":[{"kind":"guess"}]}"#;
    assert_eq!(parse_reply(bad_kind).unwrap_err(), ErrorClass::Syntax);
    assert_eq!(parse_reply("not json").unwrap_err(), ErrorClass::Syntax);
    let five = format!(
        r#"{{"method":"SELECT 1","template":"x","intent":"i","checks":[{}]}}"#,
        [r#"{"kind":"rows_between","min":1,"max":1}"#; 5].join(",")
    );
    assert_eq!(parse_reply(&five).unwrap_err(), ErrorClass::Syntax);
    let long_method = format!(
        r#"{{"method":"{}","template":"x","intent":"i"}}"#,
        "a".repeat(8193)
    );
    assert_eq!(parse_reply(&long_method).unwrap_err(), ErrorClass::Syntax);
    let long_template = format!(
        r#"{{"method":"x","template":"{}","intent":"i"}}"#,
        "a".repeat(4097)
    );
    assert_eq!(parse_reply(&long_template).unwrap_err(), ErrorClass::Syntax);
    let long_intent = format!(
        r#"{{"method":"x","template":"t","intent":"{}"}}"#,
        "ø".repeat(301)
    );
    assert_eq!(parse_reply(&long_intent).unwrap_err(), ErrorClass::Syntax);
    let ok_intent = format!(
        r#"{{"method":"x","template":"t","intent":"{}"}}"#,
        "ø".repeat(300)
    );
    assert!(parse_reply(&ok_intent).is_ok());
}

#[test]
fn plan_schema_is_json() {
    let v: serde_json::Value = serde_json::from_str(PLAN_SCHEMA).unwrap();
    assert_eq!(v["type"], "object");
    assert_eq!(v["additionalProperties"], false);
    assert_eq!(v["properties"]["method"]["maxLength"], 8192);
    assert_eq!(v["properties"]["template"]["maxLength"], 4096);
    assert_eq!(v["properties"]["intent"]["maxLength"], 300);
    assert_eq!(v["properties"]["checks"]["maxItems"], 4);
    let req: Vec<&str> = v["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    for f in ["method", "template", "intent"] {
        assert!(req.contains(&f), "{f}");
    }
}

#[test]
fn odd_unicode_never_panics() {
    let odd = ["İ", "\u{212A}", "ß", "ﬃ", "é\u{301}"];
    for w in odd {
        let long = w.repeat(200);
        for sql in [
            format!("SELECT c.id FROM {w} c"),
            format!("SELECT c.{w} FROM customers c"),
            format!("SELECT {w}(c.id) AS x FROM customers c"),
            format!("SELECT c.id FROM customers c WHERE c.city = '{w}'"),
            format!("SELECT c.id FROM \"{long}\" c"),
            format!("SELECT \"{long}\" AS x FROM customers c"),
            format!("SELECT c.id AS \"{w}\" FROM customers c"),
            format!("SELECT {w}"),
        ] {
            if let Err(e) = validate(&sql, &schema(), &public(), &params()) {
                if let Some(d) = &e.detail {
                    assert!(d.chars().count() <= 120);
                }
            }
        }
    }
}

/// Outcome of `sql` as (class or "ok"), detail.
fn outcome(sql: &str, s: &Schema) -> (String, Option<String>) {
    match validate(sql, s, &public(), &ps_for(sql)) {
        Ok(_) => ("ok".into(), None),
        Err(e) => (e.class.as_str().into(), e.detail),
    }
}

#[test]
fn hidden_names_are_not_an_oracle() {
    // S1 / I4: `customers` and `city` are hidden behind `clients` / `town`.
    let a = aliased_schema();
    let pairs = [
        // CTE named like a hidden table vs a free name.
        (
            "WITH customers AS (SELECT i.id AS id FROM invoices i) SELECT x.id FROM customers x",
            "WITH zzfree AS (SELECT i.id AS id FROM invoices i) SELECT x.id FROM zzfree x",
        ),
        // Table alias named like a hidden table.
        (
            "SELECT customers.amount FROM invoices customers",
            "SELECT zzfree.amount FROM invoices zzfree",
        ),
        // CTE reference alias named like a hidden table.
        (
            "WITH t AS (SELECT i.id AS n FROM invoices i) SELECT customers.n FROM t customers",
            "WITH t AS (SELECT i.id AS n FROM invoices i) SELECT zzfree.n FROM t zzfree",
        ),
        // Output alias named like a hidden column, referenced.
        (
            "SELECT COUNT(*) AS city FROM clients c ORDER BY city",
            "SELECT COUNT(*) AS zzfree FROM clients c ORDER BY zzfree",
        ),
        (
            "SELECT c.segment, COUNT(*) AS city FROM clients c GROUP BY c.segment HAVING city > 1",
            "SELECT c.segment, COUNT(*) AS zzfree FROM clients c GROUP BY c.segment HAVING zzfree > 1",
        ),
        // Unknown hidden names fail exactly like unknown free names.
        ("SELECT c.city FROM clients c", "SELECT c.zzfree FROM clients c"),
        ("SELECT x.id FROM customers x", "SELECT x.id FROM zzfree x"),
    ];
    for (hidden, free) in pairs {
        let h = outcome(hidden, &a);
        let f = outcome(free, &a);
        assert_eq!(h.0, f.0, "{hidden} vs {free}");
        let norm = |d: Option<String>| {
            d.map(|d| {
                d.replace("zzfree", "N")
                    .replace("customers", "N")
                    .replace("city", "N")
            })
        };
        assert_eq!(norm(h.1), norm(f.1), "{hidden} vs {free}");
    }
    // Planner names render under the reserved prefix; no bare name is left
    // for SQLite to resolve.
    let v = validate(
        "SELECT COUNT(*) AS city FROM clients c ORDER BY city",
        &a,
        &public(),
        &no_entity(),
    )
    .unwrap();
    assert!(v.sql.contains("\"_p_c\""), "{}", v.sql);
    assert!(!v.sql.contains("ORDER BY \"city\""), "{}", v.sql);
    prepares(&v.sql);
    // A schema using the reserved prefix is refused, with no detail.
    let mut bad = schema();
    bad.tables[1].columns[2].name = "_p_amount".into();
    let e = validate("SELECT c.id FROM customers c", &bad, &public(), &params()).unwrap_err();
    assert_eq!(
        e,
        MethodError {
            class: ErrorClass::RuntimeError,
            detail: None
        }
    );
    let mut bad = schema();
    bad.tables[1].name = "_P_inv".into();
    let e = validate("SELECT c.id FROM customers c", &bad, &public(), &params()).unwrap_err();
    assert_eq!(e.class, ErrorClass::RuntimeError);
}

#[test]
fn rowid_names_and_duplicate_outputs_refused() {
    use ErrorClass::*;
    for sql in [
        // M5: planner names that SQLite could bind to the implicit rowid.
        "SELECT COUNT(*) AS rowid FROM customers c GROUP BY rowid",
        "SELECT COUNT(*) AS OID FROM customers c ORDER BY OID",
        "SELECT COUNT(*) AS _rowid_ FROM customers c",
        "SELECT r.id FROM customers rowid JOIN customers r ON r.id = rowid.id",
        "WITH oid AS (SELECT c.id AS id FROM customers c) SELECT o.id FROM oid o",
        // M6: duplicate top-level output names (ignoring case).
        "SELECT c.id, i.id FROM customers c JOIN invoices i ON i.customer_id = c.id",
        "SELECT c.id AS n, COUNT(*) AS N FROM customers c GROUP BY c.id",
    ] {
        assert_eq!(refused(sql), ConstructNotAllowed, "{sql}");
    }
    ok("SELECT c.id, i.id AS invoice_id FROM customers c JOIN invoices i ON i.customer_id = c.id");
}

// ---- round 3 (findings r3) ----

/// The schema with the FK column `invoices.customer_id` renamed to
/// `snapshot` (hidden) and shown to the cloud as `alias`.
fn fk_schema(snapshot: &str, alias: Option<&str>) -> Schema {
    let mut s = schema();
    s.tables[1].columns[1].name = snapshot.into();
    s.tables[1].columns[1].alias = alias.map(Into::into);
    s
}

fn outcome_in(sql: &str, s: &Schema) -> String {
    match validate(sql, s, &public(), &ps_for(sql)) {
        Ok(_) => "ok".into(),
        Err(e) => e.class.as_str().into(),
    }
}

#[test]
fn key_pairs_use_cloud_names() {
    // F1: the C-G1 pair is decided on cloud names only; the snapshot name
    // behind an alias never changes the outcome.
    let x = "SELECT c.id FROM customers c JOIN invoices i ON i.x = c.id";
    let a = outcome_in(x, &fk_schema("customer_id", Some("x")));
    let b = outcome_in(x, &fk_schema("cust_ref", Some("x")));
    assert_eq!(
        (a.as_str(), b.as_str()),
        ("construct_not_allowed", "construct_not_allowed")
    );
    let y = "SELECT c.id FROM customers c JOIN invoices i ON i.customer_id = c.id";
    let a = outcome_in(y, &fk_schema("customer_id", None));
    let b = outcome_in(y, &fk_schema("cust_ref", Some("customer_id")));
    assert_eq!((a.as_str(), b.as_str()), ("ok", "ok"));
    // The key's cloud name counts too: `customer_<cloud key>`.
    let mut k = schema();
    k.tables[0].columns[0].alias = Some("nr".into());
    assert_eq!(
        outcome_in(
            "SELECT c.nr FROM customers c JOIN invoices i ON i.customer_id = c.nr",
            &k
        ),
        "construct_not_allowed"
    );
    k.tables[1].columns[1].alias = Some("customer_nr".into());
    assert_eq!(
        outcome_in(
            "SELECT c.nr FROM customers c JOIN invoices i ON i.customer_nr = c.nr",
            &k
        ),
        "ok"
    );
}

#[test]
fn no_literals_on_keys_and_type_mismatch() {
    // F2: a literal on an entity key or an FK column defeats the pin.
    use ErrorClass::*;
    for sql in [
        format!("SELECT COUNT(*) AS n {J} AND c.id = 7"),
        format!("SELECT COUNT(*) AS n {J} AND c.id IN (7, 8)"),
        format!("SELECT COUNT(*) AS n {J} AND c.id > -1"),
        format!("SELECT COUNT(*) AS n {J} AND i.customer_id = 7"),
        format!("SELECT COUNT(*) AS n {J} AND i.customer_id <> 0"),
        format!("SELECT COUNT(*) AS n {J} AND i.id = 3"),
        "SELECT COUNT(*) AS n FROM payments p WHERE p.invoice_id = 3".to_string(),
        "WITH t AS (SELECT i.customer_id AS cid FROM invoices i) \
         SELECT t.cid FROM t WHERE t.cid = 5"
            .to_string(),
        // Type mismatches.
        "SELECT c.id FROM customers c WHERE c.city = 5".to_string(),
        "SELECT i.id FROM invoices i WHERE i.issued > 3".to_string(),
        "SELECT i.id FROM invoices i WHERE i.amount = '2026-01-01'".to_string(),
        "SELECT i.status, COUNT(*) AS n FROM invoices i GROUP BY i.status \
         HAVING COUNT(*) > '2026-01-01'"
            .to_string(),
        "SELECT i.status, MAX(i.issued) AS m FROM invoices i GROUP BY i.status \
         HAVING MAX(i.issued) > 5"
            .to_string(),
    ] {
        assert_eq!(refused(&sql), LiteralNotAllowed, "{sql}");
    }
    for sql in [
        "SELECT i.id FROM invoices i WHERE i.amount >= 90 AND i.status = 'open' \
         AND i.issued >= '2026-01-01'",
        "SELECT i.status, COUNT(*) AS n FROM invoices i GROUP BY i.status HAVING COUNT(*) > 2",
    ] {
        prepares(&ok(sql).sql);
    }
}

#[test]
fn join_fan_out_refused() {
    // F3: a join must not repeat the rows an aggregate reads.
    let k = "FROM customers c JOIN invoices i ON i.customer_id = c.id";
    for sql in [
        // Two children of one key; one table twice.
        "SELECT SUM(i.amount) AS s FROM customers c JOIN invoices i ON i.customer_id = c.id \
         JOIN invoices j ON j.customer_id = c.id WHERE c.id = :p1"
            .to_string(),
        "SELECT SUM(i.amount) - SUM(p.amount) AS owed FROM customers c \
         JOIN invoices i ON i.customer_id = c.id JOIN payments p ON p.customer_id = c.id \
         WHERE c.id = :p1"
            .to_string(),
        "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
         JOIN payments p ON p.customer_id = c.id WHERE c.id = :p1"
            .to_string(),
        "SELECT c2.id FROM customers c JOIN invoices i ON i.customer_id = c.id \
         JOIN customers c2 ON c2.id = i.customer_id"
            .to_string(),
        "SELECT i.id, j.id AS j_id FROM customers c JOIN invoices i ON i.customer_id = c.id \
         JOIN invoices j ON j.customer_id = c.id"
            .to_string(),
        // An aggregate over a column the join repeats.
        format!("SELECT SUM(c.credit_limit) AS s {k}"),
        format!("SELECT AVG(c.credit_limit) AS s {k}"),
        format!("SELECT COUNT(c.city) AS s {k}"),
        format!("SELECT SUM(DISTINCT c.credit_limit) AS s {k}"),
        "SELECT SUM(i.amount) AS s FROM customers c JOIN invoices i ON i.customer_id = c.id \
         JOIN payments p ON p.invoice_id = i.id"
            .to_string(),
        // Laundered through a CTE column.
        "WITH t AS (SELECT c.credit_limit AS cl, i.customer_id AS cid FROM customers c \
         JOIN invoices i ON i.customer_id = c.id) SELECT SUM(t.cl) AS s FROM t"
            .to_string(),
        // A CTE key side that is not one row per key.
        "WITH t AS (SELECT c.id AS cid FROM customers c JOIN invoices i \
         ON i.customer_id = c.id) \
         SELECT SUM(p.amount) AS s FROM t JOIN payments p ON p.customer_id = t.cid"
            .to_string(),
        // One join linking to two earlier sources.
        "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
         JOIN payments p ON p.customer_id = c.id AND p.invoice_id = i.id"
            .to_string(),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // Allowed: MIN/MAX/COUNT(*)/COUNT(DISTINCT) over the key side, a chain,
    // and the two-child balance through per-key CTEs.
    for sql in [
        format!(
            "SELECT MIN(c.credit_limit) AS m, MAX(c.credit_limit) AS x, COUNT(*) AS n, \
             COUNT(DISTINCT c.id) AS k {k}"
        ),
        "SELECT SUM(p.amount) AS s, COUNT(*) AS n FROM customers c \
         JOIN invoices i ON i.customer_id = c.id JOIN payments p ON p.invoice_id = i.id \
         WHERE c.id = :p1"
            .to_string(),
        BALANCE.to_string(),
    ] {
        prepares(&ok(&sql).sql);
    }
    let v = ok(
        "WITH inv AS (SELECT i.customer_id AS cid, SUM(i.amount) AS s FROM invoices i \
         GROUP BY i.customer_id), \
         pay AS (SELECT p.customer_id AS cid, SUM(p.amount) AS s FROM payments p \
         GROUP BY p.customer_id) \
         SELECT SUM(inv.s) AS invoiced, SUM(pay.s) AS paid FROM customers c \
         JOIN inv ON inv.cid = c.id JOIN pay ON pay.cid = c.id WHERE c.id = :p1",
    );
    assert_eq!(
        v.entity_filters[0].linked,
        vec![
            ("invoices".to_string(), "customer_id".to_string()),
            ("payments".to_string(), "customer_id".to_string())
        ]
    );
    assert_eq!(v.aggregates_nullable, vec![0, 1]);
    prepares(&v.sql);
}

#[test]
fn cte_bodies_have_no_order_or_limit() {
    // F4: a CTE with LIMIT 1 can make a COUNT 0 for an existing entity.
    for tail in ["ORDER BY i.customer_id", "LIMIT 1", "LIMIT 1 OFFSET 2"] {
        let sql = format!(
            "WITH t AS (SELECT i.customer_id AS cid FROM invoices i {tail}) \
             SELECT COUNT(*) AS n FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1"
        );
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn identical_arith_operands_refused() {
    // F5: `x - x` is a constant whatever the data.
    for sql in [
        "SELECT SUM(c.credit_limit) - SUM(c.credit_limit) AS z FROM customers c",
        "SELECT SUM(i.amount) / SUM(i.amount) AS z FROM invoices i",
        "SELECT (SUM(i.amount)) - SUM(i.amount) AS z FROM invoices i",
        "SELECT COUNT(*) - COUNT(*) AS z FROM invoices i",
    ] {
        assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    ok("SELECT SUM(i.amount) - MIN(i.amount) AS z FROM invoices i");
}

#[test]
fn key_columns_are_structural() {
    // G1: an entity key or FK column (by origin, through CTEs) appears only
    // in a key-pair ON, the entity pin, GROUP BY, a plain output column or
    // COUNT(DISTINCT col). Anywhere else it can defeat the pin.
    use ErrorClass::*;
    let cte = "WITH t AS (SELECT i.customer_id AS cid FROM invoices i GROUP BY i.customer_id)";
    for (sql, want) in [
        // Literal inside an aggregate in HAVING (CTE and outermost).
        (
            "WITH t AS (SELECT i.customer_id AS cid, COUNT(*) AS k FROM invoices i \
             GROUP BY i.customer_id HAVING MIN(i.customer_id) = 7) \
             SELECT COUNT(*) AS n FROM customers c JOIN t ON c.id = t.cid WHERE c.id = :p1"
                .to_string(),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} HAVING MIN(c.id) = 7"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} HAVING MAX(i.customer_id) > :p6"),
            ConstructNotAllowed,
        ),
        // Non-entity params on a key or FK column.
        (
            format!("SELECT COUNT(*) AS n {J} AND i.customer_id = :p6"),
            ParamMisuse,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND c.id = :p6"),
            ParamMisuse,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.customer_id <> :p6"),
            ParamMisuse,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND i.customer_id = :p2"),
            ParamMisuse,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND c.id IN (:p6)"),
            ParamMisuse,
        ),
        (
            format!(
                "SELECT COUNT(*) AS n {J} AND i.issued >= :p3_from AND i.issued < :p3_to \
                 AND i.id < :p6"
            ),
            ParamMisuse,
        ),
        (
            format!("{cte} SELECT COUNT(*) AS n FROM t WHERE t.cid = :p6"),
            ParamMisuse,
        ),
        // A Text param typed on a key column.
        (
            format!("SELECT COUNT(*) AS n {J} AND c.id = :p7"),
            ParamType,
        ),
        // Inside MIN/MAX/SUM/AVG/COUNT(col), directly or through a CTE.
        (format!("SELECT MIN(c.id) AS m {J}"), ConstructNotAllowed),
        (
            format!("SELECT MAX(i.customer_id) AS m {J}"),
            ConstructNotAllowed,
        ),
        (
            "SELECT SUM(i.id) AS s FROM invoices i".to_string(),
            ConstructNotAllowed,
        ),
        (
            "SELECT AVG(DISTINCT p.invoice_id) AS s FROM payments p".to_string(),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(i.customer_id) AS k {J}"),
            ConstructNotAllowed,
        ),
        (
            format!("{cte} SELECT MAX(t.cid) AS m FROM t"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} HAVING SUM(i.id) > 2"),
            ConstructNotAllowed,
        ),
        // ORDER BY is not a structural place either.
        (
            "SELECT i.id, i.amount FROM invoices i ORDER BY i.id LIMIT 3".to_string(),
            ConstructNotAllowed,
        ),
    ] {
        assert_eq!(refused(&sql), want, "{sql}");
    }
    // The structural places stay open.
    for sql in [
        format!("SELECT COUNT(DISTINCT i.customer_id) AS k, COUNT(DISTINCT i.id) AS m {J}"),
        "SELECT c.id, c.segment, SUM(i.amount) AS total FROM invoices i JOIN customers c \
         ON c.id = i.customer_id GROUP BY c.id, c.segment ORDER BY total DESC LIMIT 10"
            .to_string(),
        format!(
            "{cte} SELECT COUNT(*) AS n FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1"
        ),
        format!("{cte} SELECT COUNT(DISTINCT t.cid) AS n FROM t"),
        "SELECT i.id, i.amount FROM invoices i WHERE i.amount > :p2".to_string(),
    ] {
        prepares(&ok(&sql).sql);
    }
}

#[test]
fn no_offset_and_limit_at_least_one() {
    // G2: OFFSET or LIMIT 0 give zero rows for an existing entity.
    for tail in [
        "LIMIT 1 OFFSET 1",
        "LIMIT 0",
        "LIMIT 00",
        "LIMIT 1, 1",
        "LIMIT 5 OFFSET 0",
    ] {
        let sql = format!("SELECT COUNT(*) AS n {J} {tail}");
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // T7 (R49-4): every LIMIT needs an ORDER BY on an output column.
    for tail in ["ORDER BY n LIMIT 1", "ORDER BY n LIMIT 10"] {
        prepares(&ok(&format!("SELECT COUNT(*) AS n {J} {tail}")).sql);
    }
}

#[test]
fn no_constant_differences() {
    // G3: duplicate output expressions in one block, and `-` / `/` whose
    // sides are the same multiset of `+`-joined aggregates.
    for sql in [
        "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS s, SUM(i.amount) AS s2 \
         FROM invoices i GROUP BY i.customer_id) \
         SELECT SUM(t.s) - SUM(t.s2) AS z FROM customers c JOIN t ON t.cid = c.id \
         WHERE c.id = :p1",
        "SELECT SUM(i.amount) AS a, SUM(i.amount) AS b FROM invoices i",
        "SELECT i.status, i.status AS s2 FROM invoices i",
        "SELECT (SUM(i.amount) + MAX(i.amount)) - (MAX(i.amount) + SUM(i.amount)) AS z \
         FROM invoices i",
        "SELECT (SUM(i.amount) + MAX(i.amount)) / (MAX(i.amount) + SUM(i.amount)) AS z \
         FROM invoices i",
        // Two operators (ruling C-CAP).
        "SELECT (SUM(i.amount) + MAX(i.amount)) - MIN(i.amount) AS z FROM invoices i",
        "SELECT SUM(i.amount) + COUNT(*) + MAX(i.amount) - (MAX(i.amount) + (COUNT(*) + \
         SUM(i.amount))) AS z FROM invoices i",
    ] {
        assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    prepares(&ok("SELECT SUM(i.amount) AS s, MAX(i.amount) AS m FROM invoices i").sql);
}

/// Two per-customer CTEs over different tables (or the same body twice).
fn two_ctes(a: &str, b: &str, outer: &str) -> String {
    format!(
        "WITH a AS (SELECT {a}), b AS (SELECT {b}) \
         SELECT {outer} FROM customers c JOIN a ON a.cid = c.id JOIN b ON b.cid = c.id \
         WHERE c.id = :p1"
    )
}

const INV: &str = "i.customer_id AS cid, SUM(i.amount) AS s FROM invoices i GROUP BY i.customer_id";
const PAY: &str = "p.customer_id AS cid, SUM(p.amount) AS s FROM payments p GROUP BY p.customer_id";

#[test]
fn constants_compared_by_structure() {
    // Round 5 (H1/H2/I1/M1): expressions are compared by a structural
    // fingerprint (aggregate kind, DISTINCT, column origin through CTEs),
    // never by rendered text. One rule: no fingerprint twice in one
    // arithmetic tree; no two outputs of a block with one fingerprint.
    let inv2 = "j.customer_id AS cid, sum(j.amount) AS s FROM invoices j GROUP BY j.customer_id";
    for sql in [
        // I1: case, parentheses.
        "SELECT SUM(i.amount) - sum(i.amount) AS z FROM invoices i".to_string(),
        "SELECT SUM(i.amount) - SUM((i.amount)) AS z FROM invoices i".to_string(),
        "SELECT SUM(i.amount) / Sum(i.amount) AS z FROM invoices i".to_string(),
        "SELECT ((SUM(i.amount))) - (sum(((i.amount)))) AS z FROM invoices i".to_string(),
        "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS s, sum(i.amount) AS s2 \
         FROM invoices i GROUP BY i.customer_id) \
         SELECT SUM(t.s) - SUM(t.s2) AS z FROM customers c JOIN t ON t.cid = c.id \
         WHERE c.id = :p1"
            .to_string(),
        // H1: reordered leaves.
        "SELECT SUM(i.amount) + MAX(i.amount) - MAX(i.amount) - SUM(i.amount) AS z \
         FROM invoices i"
            .to_string(),
        // M1: any fingerprint twice in one arithmetic tree.
        "SELECT SUM(i.amount) - MAX(i.amount) - SUM(i.amount) + MAX(i.amount) AS z \
         FROM invoices i"
            .to_string(),
        "SELECT (SUM(i.amount) * MAX(i.amount)) - (MAX(i.amount) * SUM(i.amount)) AS z \
         FROM invoices i"
            .to_string(),
        "SELECT (SUM(i.amount) + MAX(i.amount)) - (MAX(i.amount) + MIN(i.amount)) AS z \
         FROM invoices i"
            .to_string(),
        // MIN/MAX DISTINCT is meaningless.
        "SELECT MIN(DISTINCT i.amount) AS m FROM invoices i".to_string(),
        "SELECT MAX(DISTINCT i.amount) AS m FROM invoices i".to_string(),
        // H2: duplicate outputs, in a block and through a CTE.
        "SELECT SUM(i.amount) AS a, sum((i.amount)) AS b FROM invoices i".to_string(),
        "SELECT i.status, (i.status) AS s2 FROM invoices i".to_string(),
        "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS s FROM invoices i \
         GROUP BY i.customer_id) \
         SELECT SUM(t.s) AS a, sum(t.s) AS b FROM customers c JOIN t ON t.cid = c.id \
         WHERE c.id = :p1"
            .to_string(),
        // Two CTEs with the same body: the same fingerprint through origin.
        two_ctes(INV, inv2, "SUM(a.s) - SUM(b.s) AS z"),
        two_ctes(INV, inv2, "SUM(a.s) / SUM(b.s) AS z"),
        two_ctes(INV, inv2, "SUM(a.s) AS x, SUM(b.s) AS y"),
        // Ruling C-CAP: no arithmetic over CTE columns, even of different
        // origins.
        two_ctes(INV, PAY, "SUM(a.s) / SUM(b.s) AS r"),
        two_ctes(INV, PAY, "SUM(a.s) - SUM(b.s) AS d"),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // Allowed: two outputs of different origins; DISTINCT is part of the fingerprint
    // (SUM(DISTINCT x) / SUM(x) is not a constant: it varies with repeats).
    for sql in [
        two_ctes(INV, PAY, "SUM(a.s) AS x, SUM(b.s) AS y"),
        "SELECT SUM(DISTINCT i.amount) / SUM(i.amount) AS r FROM invoices i".to_string(),
        "SELECT MAX(i.amount) - MIN(i.amount) AS w, SUM(i.amount) / COUNT(*) AS m \
         FROM invoices i"
            .to_string(),
    ] {
        prepares(&ok(&sql).sql);
    }
    // The rendered SQL is canonical: aggregate names upper-case, redundant
    // parentheses gone.
    let v = ok("SELECT sum((i.amount)) AS s, (count(*)) AS n FROM invoices i");
    assert!(v.sql.contains("SUM(\"_p_i\".\"amount\")"), "{}", v.sql);
    assert!(v.sql.contains("COUNT(*)"), "{}", v.sql);
    assert!(!v.sql.contains("(("), "{}", v.sql);
    prepares(&v.sql);
    let v = ok("SELECT (SUM(i.amount)) - (MAX((i.amount))) AS z FROM invoices i");
    assert!(!v.sql.contains("(("), "{}", v.sql);
    assert!(
        v.sql.contains("SUM(\"_p_i\".\"amount\") - MAX("),
        "{}",
        v.sql
    );
}

#[test]
fn count_distinct_key_only_as_outer_output() {
    // M2: COUNT(DISTINCT key/FK) only as an outermost output item.
    let k = "FROM customers c JOIN invoices i ON i.customer_id = c.id WHERE c.id = :p1";
    for sql in [
        format!("SELECT COUNT(DISTINCT c.id) - COUNT(DISTINCT i.customer_id) AS z {k}"),
        format!("SELECT COUNT(*) - COUNT(DISTINCT i.id) AS z {k}"),
        format!("SELECT COUNT(*) AS n {k} HAVING COUNT(DISTINCT i.id) > 1"),
        format!("SELECT COUNT(DISTINCT i.id) AS m {k} HAVING m > 1"),
        "WITH t AS (SELECT i.status AS st FROM invoices i GROUP BY i.status \
         HAVING COUNT(DISTINCT i.customer_id) = 2) SELECT t.st FROM t"
            .to_string(),
        "WITH t AS (SELECT i.status AS st, COUNT(DISTINCT i.customer_id) AS k \
         FROM invoices i GROUP BY i.status) SELECT t.st FROM t WHERE t.k = 2"
            .to_string(),
        "WITH t AS (SELECT i.status AS st, COUNT(DISTINCT i.customer_id) AS k \
         FROM invoices i GROUP BY i.status) SELECT t.st, t.k FROM t"
            .to_string(),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    for sql in [
        format!("SELECT COUNT(DISTINCT i.id) AS m, COUNT(*) AS n {k}"),
        "SELECT c.city, COUNT(DISTINCT c.id) AS n FROM customers c GROUP BY c.city \
         ORDER BY n DESC LIMIT 5"
            .to_string(),
    ] {
        prepares(&ok(&sql).sql);
    }
}

#[test]
fn arithmetic_is_capped() {
    // Ruling C-CAP: arithmetic only in the outermost SELECT, one operator,
    // each operand one aggregate over a base-table column (or COUNT(*)),
    // with disjoint normalised leaves (AVG(x) = {SUM(x), COUNT(*)},
    // COUNT(col) = COUNT(*)).
    let cte = "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS s FROM invoices i \
               GROUP BY i.customer_id)";
    let tail = "FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1";
    for sql in [
        // Arithmetic over a CTE column.
        format!("{cte} SELECT SUM(t.s) - COUNT(*) AS z {tail}"),
        format!("{cte} SELECT SUM(t.s) / MAX(c.credit_limit) AS z {tail}"),
        // Commutative chains hidden in CTE columns (round-5 re-review).
        format!(
            "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) + MAX(i.amount) AS x, \
             MAX(i.amount) + SUM(i.amount) AS y FROM invoices i GROUP BY i.customer_id) \
             SELECT SUM(t.x) - SUM(t.y) AS z {tail}"
        ),
        // A CTE with an arithmetic output.
        "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) - MIN(i.amount) AS d \
         FROM invoices i GROUP BY i.customer_id) SELECT t.cid FROM t"
            .to_string(),
        // Overlapping normalised leaves.
        "SELECT AVG(i.amount) / SUM(i.amount) AS z FROM invoices i".to_string(),
        "SELECT AVG(i.amount) / COUNT(i.amount) AS z FROM invoices i".to_string(),
        "SELECT AVG(i.amount) * COUNT(*) AS z FROM invoices i".to_string(),
        "SELECT COUNT(i.amount) - COUNT(*) AS z FROM invoices i".to_string(),
        "SELECT SUM(i.amount) - SUM(i.amount) AS z FROM invoices i".to_string(),
        // Two operators.
        "SELECT SUM(i.amount) + MAX(i.amount) - MIN(i.amount) AS z FROM invoices i".to_string(),
        "SELECT (SUM(i.amount) - SUM(i.discount)) / COUNT(*) AS z FROM invoices i".to_string(),
        // Duplicate outputs: commutative operands are sorted.
        "SELECT SUM(i.amount) + SUM(i.discount) AS a, SUM(i.discount) + SUM(i.amount) AS b \
         FROM invoices i"
            .to_string(),
        "SELECT SUM(i.amount) * MAX(i.discount) AS a, MAX(i.discount) * SUM(i.amount) AS b \
         FROM invoices i"
            .to_string(),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    for sql in [
        "SELECT SUM(i.amount) / SUM(i.discount) AS share FROM invoices i".to_string(),
        "SELECT SUM(i.amount) - SUM(i.discount) AS net FROM invoices i".to_string(),
        "SELECT SUM(i.amount) * MAX(i.discount) AS p FROM invoices i".to_string(),
        "SELECT SUM(i.amount) + SUM(i.discount) AS a, SUM(i.amount) - SUM(i.discount) AS b, \
         SUM(i.discount) - SUM(i.amount) AS c FROM invoices i"
            .to_string(),
        format!("SELECT SUM(i.amount) / MAX(c.credit_limit) AS used {J}"),
        "SELECT MAX(i.amount) - MIN(i.amount) AS w, SUM(i.amount) / COUNT(*) AS m \
         FROM invoices i"
            .to_string(),
        "SELECT AVG(i.amount) / MAX(i.amount) AS r FROM invoices i".to_string(),
    ] {
        prepares(&ok(&sql).sql);
    }
}

// ---- plan 45 T2 fix round 2: join edges and the fan-out rule ----

/// `schema()` plus invoice_lines(id, invoice_id, qty, sku): invoice_id is the
/// C-G1 FK of `invoices.id` (invoices is declared as an entity).
fn schema_lines() -> Schema {
    use ColType::*;
    use ColumnClass::*;
    let mut s = schema();
    s.tables.push(TableInfo {
        name: "invoice_lines".into(),
        alias: None,
        rows: 20000,
        columns: vec![
            col("id", Integer, Identifier),
            col("invoice_id", Integer, Identifier),
            col("qty", Integer, Sensitive),
            col("sku", Text, Public),
        ],
    });
    s
}

#[test]
fn fan_out_over_a_declared_child_is_refused() {
    let s = schema_lines();
    // The invoice amount repeats once per line.
    let sql = "SELECT SUM(i.amount) AS s FROM invoices i \
               JOIN invoice_lines l ON l.invoice_id = i.id";
    assert_eq!(
        class_of(sql, &s, &no_entity()),
        ErrorClass::ConstructNotAllowed
    );
    // A many-to-one lookup: aggregate the child, join its parent.
    let sql = "SELECT SUM(l.qty) AS q FROM invoice_lines l \
               JOIN invoices i ON i.id = l.invoice_id";
    let v = validate(sql, &s, &public(), &no_entity()).expect("allowed");
    assert_eq!(
        v.sources,
        vec!["invoice_lines".to_string(), "invoices".to_string()]
    );
    assert_eq!(
        v.joins,
        vec![saiife_shield::sql::JoinEdge {
            joined: 1,
            key: 1,
            fk: 0,
            key_table: "invoices".into(),
            fk_table: "invoice_lines".into(),
            fan: true,
        }]
    );
    assert!(v.pinned_sources.is_empty());
}

#[test]
fn second_instance_of_a_table_is_refused() {
    let sql = "SELECT COUNT(*) AS n FROM customers a JOIN customers b ON a.id = b.id \
               WHERE a.id = :p1";
    assert!(validate(sql, &schema(), &public(), &params()).is_err());
}

#[test]
fn join_edges_and_pinned_source() {
    let v = ok(BALANCE);
    assert_eq!(
        v.sources,
        vec!["invoices".to_string(), "customers".to_string()]
    );
    assert_eq!(v.joins.len(), 1);
    assert_eq!(
        (v.joins[0].joined, v.joins[0].key, v.joins[0].fk),
        (1, 1, 0)
    );
    assert_eq!(v.joins[0].key_table, "customers");
    assert_eq!(v.joins[0].fk_table, "invoices");
    assert!(v.joins[0].fan);
    assert_eq!(v.pinned_sources, vec![1]);
}

#[test]
fn sum_and_avg_need_a_number_column() {
    // Plan 45 final review I2: SQLite sums the leading digits of a TEXT or
    // DATE value ('2026-07-01' is 2026) or gives 0.0.
    for sql in [
        "SELECT SUM(i.status) AS s FROM invoices i",
        "SELECT AVG(i.issued) AS a FROM invoices i",
        "SELECT SUM(DISTINCT c.city) AS s FROM customers c",
        "SELECT AVG(DISTINCT i.status) AS a FROM invoices i",
        // By origin through a CTE.
        "WITH t AS (SELECT i.customer_id AS cid, MAX(i.issued) AS d FROM invoices i \
         GROUP BY i.customer_id) SELECT SUM(t.d) AS s FROM t",
        // Arithmetic is between numbers only.
        "SELECT MAX(i.issued) - MIN(i.issued) AS w FROM invoices i",
        "SELECT COUNT(*) / MAX(i.status) AS w FROM invoices i",
    ] {
        assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // MIN / MAX / COUNT over TEXT and DATE stay.
    let v = ok(
        "SELECT MIN(i.issued) AS a, MAX(i.status) AS b, COUNT(i.status) AS n \
         FROM invoices i",
    );
    prepares(&v.sql);
    // A CTE count is a number.
    ok(
        "WITH t AS (SELECT i.customer_id AS cid, COUNT(*) AS n FROM invoices i \
        GROUP BY i.customer_id) SELECT AVG(t.n) AS a FROM t",
    );
}

#[test]
fn division_renders_as_real() {
    // Plan 45 final review I1 (ruling F-b): the left operand of `/` is cast
    // to REAL in the rendered SQL only.
    let v = ok("SELECT SUM(i.amount) / COUNT(*) AS m FROM invoices i");
    assert_eq!(
        v.sql,
        "SELECT CAST(SUM(\"_p_i\".\"amount\") AS REAL) / COUNT(*) AS \"m\" \
         FROM \"invoices\" \"_p_i\""
    );
    prepares(&v.sql);
    // Other operators are left alone.
    let v = ok("SELECT SUM(i.amount) - SUM(i.discount) AS d FROM invoices i");
    assert!(!v.sql.contains("CAST"), "{}", v.sql);
    // The planner's grammar still has no CAST.
    assert_eq!(
        refused("SELECT CAST(SUM(i.amount) AS REAL) / COUNT(*) AS m FROM invoices i"),
        ErrorClass::ConstructNotAllowed
    );
}

/// Plan 47 Task 45j: the fixture with `invoices.customer_id` renamed to the
/// non-conventional `cust`, and the policy-declared joins
/// `invoices.cust -> customers.id` and `payments.invoice_id -> invoices.id`
/// (`payments.customer_id -> customers.id` is NOT declared).
fn declared_schema() -> Schema {
    let mut s = schema();
    s.tables[1].columns[1].name = "cust".into();
    let j = |entity: &str, table: &str, column: &str| KeyJoin {
        entity: entity.into(),
        key: "id".into(),
        table: table.into(),
        column: column.into(),
    };
    s.joins = vec![
        j("customers", "invoices", "cust"),
        j("invoices", "payments", "invoice_id"),
    ];
    s.joins.sort();
    s
}

fn declared_ok(sql: &str, schema: &Schema) -> saiife_shield::sql::Validated {
    match validate(sql, schema, &public(), &ps_for(sql)) {
        Ok(v) => v,
        Err(e) => panic!("{sql}: refused {e:?}"),
    }
}

#[test]
fn declared_join_validates() {
    let s = declared_schema();
    let sql = "SELECT SUM(i.amount) AS owed FROM invoices i JOIN customers c ON i.cust = c.id \
               WHERE c.id = :p1";
    let v = declared_ok(sql, &s);
    assert_eq!(
        v.entity_filters,
        vec![EntityFilter {
            param: "p1".into(),
            table: "customers".into(),
            key: "id".into(),
            linked: vec![("invoices".into(), "cust".into())],
        }]
    );
    assert_eq!(v.joins.len(), 1);
    assert_eq!(v.joins[0].key_table, "customers");
    assert_eq!(v.joins[0].fk_table, "invoices");
    assert!(v.joins[0].fan);
    // A declared join keeps working through a CTE (origin tracking).
    declared_ok(
        "WITH t AS (SELECT k.cust AS cid, SUM(k.amount) AS s FROM invoices k \
         GROUP BY k.cust) SELECT t.s FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1",
        &s,
    );
    // The declared FK is structural, exactly as a conventional FK is.
    use ErrorClass::*;
    let j = "FROM invoices i JOIN customers c ON c.id = i.cust WHERE c.id = :p1";
    for (sql, want) in [
        (format!("SELECT MAX(i.cust) AS m {j}"), ConstructNotAllowed),
        (
            format!("SELECT COUNT(i.cust) AS m {j}"),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {j} AND i.cust = :p6"),
            ParamMisuse,
        ),
        (
            "SELECT i.cust, i.amount FROM invoices i ORDER BY i.cust LIMIT 3".to_string(),
            ConstructNotAllowed,
        ),
    ] {
        assert_eq!(class_of(&sql, &s, &ps_for(&sql)), want, "{sql}");
    }
    declared_ok(&format!("SELECT COUNT(DISTINCT i.cust) AS k {j}"), &s);
    // Selecting the FK as output: refused as the conventional FK is once it
    // is classed Identifier.
    let mut ident = s.clone();
    ident.tables[1].columns[1].class = ColumnClass::Identifier;
    let mut conv = ident_keys();
    conv.joins.clear();
    let out = "SELECT i.cust AS k FROM invoices i";
    assert_eq!(
        class_of(out, &ident, &ps_for(out)),
        class_of(
            "SELECT i.customer_id AS k FROM invoices i",
            &conv,
            &no_entity()
        )
    );
    assert_eq!(class_of(out, &ident, &ps_for(out)), IdentifierOutput);
    // Without the declaration the same method is refused: `cust` is not a
    // C-G1 name.
    let mut plain = s.clone();
    plain.joins.clear();
    assert_eq!(class_of(sql, &plain, &ps_for(sql)), ConstructNotAllowed);
}

#[test]
fn undeclared_join_refused() {
    // The declared set is authoritative when present: `payments.customer_id`
    // follows C-G1 but is not declared, so it is no join.
    let s = declared_schema();
    let sql = "SELECT SUM(p.amount) AS s FROM payments p JOIN customers c \
               ON p.customer_id = c.id WHERE c.id = :p1";
    assert_eq!(
        class_of(sql, &s, &ps_for(sql)),
        ErrorClass::ConstructNotAllowed
    );
    // ... and not a key column either (a plain integer column there).
    declared_ok("SELECT MAX(p.customer_id) AS m FROM payments p", &s);
    // The declared one beside it still joins.
    declared_ok(
        "SELECT SUM(p.amount) AS s FROM payments p JOIN invoices i ON p.invoice_id = i.id",
        &s,
    );
    // A declared pair under a cloud alias: decided by the snapshot pair
    // the alias resolves to, never by the alias text (review F1).
    let mut aliased = s.clone();
    aliased.tables[1].columns[1].alias = Some("customer_id".into());
    declared_ok(
        "SELECT SUM(i.amount) AS s FROM invoices i JOIN customers c \
         ON i.customer_id = c.id WHERE c.id = :p1",
        &aliased,
    );
    let mut renamed = s.clone();
    renamed.tables[2].columns[1].alias = Some("cust".into());
    let sql = "SELECT SUM(p.amount) AS s FROM payments p JOIN customers c \
               ON p.cust = c.id WHERE c.id = :p1";
    assert_eq!(
        class_of(sql, &renamed, &ps_for(sql)),
        ErrorClass::ConstructNotAllowed
    );
}

#[test]
fn empty_joins_keep_convention() {
    // `joins: vec![]` means the C-G1 joins, as plan 45 decided them.
    let s = schema();
    assert!(s.joins.is_empty());
    let v = ok(
        "SELECT SUM(p.amount) AS s FROM payments p JOIN customers c \
                ON p.customer_id = c.id WHERE c.id = :p1",
    );
    assert_eq!(
        v.entity_filters[0].linked,
        vec![("payments".into(), "customer_id".into())]
    );
    // The same set stated explicitly gives the same outcome.
    let mut explicit = schema();
    explicit.joins = explicit.conventional_joins();
    assert!(!explicit.joins.is_empty());
    for sql in [
        BALANCE,
        "SELECT SUM(p.amount) AS s FROM payments p JOIN invoices i ON p.invoice_id = i.id",
    ] {
        assert_eq!(declared_ok(sql, &explicit), ok(sql), "{sql}");
    }
    assert_eq!(
        refused("SELECT MAX(p.customer_id) AS m FROM payments p"),
        ErrorClass::ConstructNotAllowed
    );
}

// ------------------------------------------- plan 49 T7: row counts (R49-4) ----

use saiife_shield::schema::ParamRole;
use saiife_shield::sql::{limit_value, LimitSpec};

fn int_param(name: &str, n: i64, role: Option<ParamRole>) -> Param {
    Param {
        name: name.into(),
        ty: ParamType::Integer,
        bound: Some(Bound::Integer(n)),
        display: n.to_string(),
        role,
    }
}

fn rc(name: &str, n: i64) -> Param {
    int_param(name, n, Some(ParamRole::RowCount))
}

const TOP: &str = "SELECT c.city, SUM(i.amount) AS revenue FROM invoices i \
     JOIN customers c ON c.id = i.customer_id GROUP BY c.city ORDER BY revenue DESC";

#[test]
fn limit_param_accepted() {
    let ps = vec![rc("p1", 5)];
    let sql = format!("{TOP} LIMIT :p1");
    let v = validate(&sql, &schema(), &public(), &ps).unwrap();
    assert_eq!(v.params_used, vec!["p1".to_string()]);
    assert_eq!(v.limit, Some(LimitSpec::Param("p1".into())));
    assert_eq!(v.order_outputs, vec![1]);
    assert_eq!(limit_value(&v, &ps).unwrap(), Some(5));
    prepares(&v.sql);
    // The expression form and several keys map to their outputs.
    let v = validate(
        "SELECT c.city, SUM(i.amount) AS revenue FROM invoices i \
         JOIN customers c ON c.id = i.customer_id GROUP BY c.city \
         ORDER BY SUM(i.amount) DESC, c.city LIMIT :p1",
        &schema(),
        &public(),
        &ps,
    )
    .unwrap();
    assert_eq!(v.order_outputs, vec![1, 0]);
    // A literal LIMIT.
    let v = validate(&format!("{TOP} LIMIT 7"), &schema(), &public(), &[]).unwrap();
    assert_eq!(v.limit, Some(LimitSpec::Literal(7)));
    assert_eq!(limit_value(&v, &[]).unwrap(), Some(7));
    // No LIMIT.
    let v = validate(TOP, &schema(), &public(), &[]).unwrap();
    assert_eq!(v.limit, None);
    assert_eq!(limit_value(&v, &[]).unwrap(), None);
}

#[test]
fn limit_param_type() {
    let mut amount = plain("p1", ParamType::Amount);
    amount.bound = Some(Bound::Amount(
        saiife_shield::schema::Decimal::parse_plain("5").unwrap(),
    ));
    assert_eq!(
        class_of(&format!("{TOP} LIMIT :p1"), &schema(), &[amount]),
        ErrorClass::ParamType
    );
    // A CTE's LIMIT: never.
    let sql = "WITH t AS (SELECT c.city AS city FROM customers c ORDER BY c.city LIMIT :p1) \
               SELECT t.city FROM t ORDER BY t.city";
    assert_eq!(
        class_of(sql, &schema(), &[rc("p1", 5)]),
        ErrorClass::ConstructNotAllowed
    );
    // A suffix or an unknown parameter.
    assert_eq!(
        class_of(&format!("{TOP} LIMIT :p1_from"), &schema(), &[rc("p1", 5)]),
        ErrorClass::ParamMisuse
    );
    assert_eq!(
        class_of(&format!("{TOP} LIMIT :p2"), &schema(), &[rc("p1", 5)]),
        ErrorClass::ParamMisuse
    );
}

#[test]
fn limit_needs_output_order() {
    let ps = vec![rc("p1", 5)];
    for sql in [
        "SELECT c.city FROM invoices i JOIN customers c ON c.id = i.customer_id \
         GROUP BY c.city ORDER BY SUM(i.amount) DESC LIMIT :p1",
        "SELECT c.city FROM invoices i JOIN customers c ON c.id = i.customer_id \
         GROUP BY c.city ORDER BY SUM(i.amount) DESC LIMIT 5",
        "SELECT c.city, SUM(i.amount) AS revenue FROM invoices i \
         JOIN customers c ON c.id = i.customer_id GROUP BY c.city \
         ORDER BY revenue DESC, COUNT(*) LIMIT :p1",
    ] {
        assert_eq!(
            class_of(sql, &schema(), &ps),
            ErrorClass::ConstructNotAllowed,
            "{sql}"
        );
    }
    // Without a LIMIT, an ORDER BY outside the output stays allowed.
    validate(
        "SELECT c.city FROM invoices i JOIN customers c ON c.id = i.customer_id \
         GROUP BY c.city ORDER BY SUM(i.amount) DESC",
        &schema(),
        &public(),
        &[],
    )
    .unwrap();
}

#[test]
fn limit_needs_row_count_role() {
    // A plain Integer in LIMIT.
    assert_eq!(
        class_of(
            &format!("{TOP} LIMIT :p1"),
            &schema(),
            &[int_param("p1", 5, None)]
        ),
        ErrorClass::ParamMisuse
    );
    // A RowCount anywhere but the outermost LIMIT.
    for sql in [
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > :p1".to_string(),
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city HAVING COUNT(*) > :p1"
            .to_string(),
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > :p1 ORDER BY n LIMIT :p1"
            .to_string(),
    ] {
        assert_eq!(
            class_of(&sql, &schema(), &[rc("p1", 5)]),
            ErrorClass::ParamMisuse,
            "{sql}"
        );
    }
    // A LIMIT with no ORDER BY, literal or parameter.
    for sql in [
        "SELECT c.city FROM customers c LIMIT 5",
        "SELECT c.city FROM customers c LIMIT :p1",
    ] {
        assert_eq!(
            class_of(sql, &schema(), &[rc("p1", 5)]),
            ErrorClass::ConstructNotAllowed,
            "{sql}"
        );
    }
}

#[test]
fn limit_value_checks_the_bound() {
    let sql = format!("{TOP} LIMIT :p1");
    let v = validate(&sql, &schema(), &public(), &[rc("p1", 5)]).unwrap();
    for bad in [
        vec![rc("p1", 0)],
        vec![rc("p1", 1_000_001)],
        vec![int_param("p1", 5, None)],
        vec![],
    ] {
        let e = limit_value(&v, &bad).unwrap_err();
        assert_eq!(e.class, ErrorClass::ParamType);
    }
    assert_eq!(
        limit_value(&v, &[rc("p1", 1_000_000)]).unwrap(),
        Some(1_000_000)
    );
}

// ---- plan 50 Task 1: the sub-query walk and [NOT] EXISTS (R50-1, R50-2) ----

/// `SELECT COUNT(*) AS n FROM customers c WHERE <w>`.
fn cust_where(w: &str) -> String {
    format!("SELECT COUNT(*) AS n FROM customers c WHERE {w}")
}

/// A child-direction `EXISTS` over invoices with extra inner conjuncts.
fn has_invoices(extra: &str) -> String {
    let extra = if extra.is_empty() {
        String::new()
    } else {
        format!(" AND {extra}")
    };
    cust_where(&format!(
        "EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id{extra})"
    ))
}

#[test]
fn not_exists_counts_customers_without_invoices() {
    let sql = cust_where("NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)");
    let v = ok(&sql);
    prepares(&v.sql);
    assert!(
        matches!(
            v.subqueries.as_slice(),
            [SubQuery { negated: true, parent: false, outer: 0, table, .. }] if table == "invoices"
        ),
        "{:?}",
        v.subqueries
    );
    assert_eq!(
        v.subqueries[0].fp,
        "exists(invoices|invoices.customer_id=customers.id|)"
    );
    assert!(
        v.sql.contains("NOT EXISTS (SELECT 1 FROM \"invoices\""),
        "{}",
        v.sql
    );
    assert!(v.entity_filters.is_empty());
    assert!(v.scalars.is_empty());
}

#[test]
fn exists_both_directions() {
    let child = cust_where(
        "EXISTS (SELECT * FROM invoices i WHERE c.id = i.customer_id AND i.status = 'open')",
    );
    let v = ok(&child);
    prepares(&v.sql);
    assert!(
        matches!(
            v.subqueries.as_slice(),
            [SubQuery {
                negated: false,
                parent: false,
                outer: 0,
                ..
            }]
        ),
        "{:?}",
        v.subqueries
    );
    assert!(v.sql.contains("EXISTS (SELECT 1 FROM"), "{}", v.sql);
    assert!(!v.sql.contains("SELECT *"), "{}", v.sql);
    let parent = "SELECT COUNT(*) AS n FROM invoices i WHERE EXISTS \
        (SELECT 1 FROM customers c WHERE c.id = i.customer_id AND c.segment = 'a')";
    let v = ok(parent);
    prepares(&v.sql);
    assert!(
        matches!(
            v.subqueries.as_slice(),
            [SubQuery { negated: false, parent: true, outer: 0, table, .. }] if table == "customers"
        ),
        "{:?}",
        v.subqueries
    );
}

#[test]
fn negated_parent_refused() {
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE NOT EXISTS \
        (SELECT 1 FROM customers c WHERE c.id = i.customer_id AND c.segment = 'a')";
    assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed);
}

#[test]
fn subquery_filters_follow_where_grammar() {
    use ErrorClass::*;
    let v = ok(&has_invoices("i.issued >= :p3_from AND i.issued < :p3_to"));
    prepares(&v.sql);
    assert!(
        v.params_used.contains(&"p3".to_string()),
        "{:?}",
        v.params_used
    );
    let v = ok(&has_invoices("i.amount > :p2"));
    prepares(&v.sql);
    let v = ok(&has_invoices("i.discount IS NULL"));
    prepares(&v.sql);
    let cases: Vec<(String, ErrorClass)> = vec![
        (has_invoices("i.status = 'disputed'"), LiteralNotAllowed),
        (has_invoices("i.customer_id = :p1"), ParamMisuse),
        (has_invoices("i.issued >= :p3_from"), ParamMisuse),
        // A half outside and the other half inside asks another question.
        (
            "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
             WHERE i.issued >= :p3_from AND EXISTS \
             (SELECT 1 FROM invoices k WHERE k.customer_id = c.id AND k.issued < :p3_to)"
                .to_string(),
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
             WHERE i.issued < :p3_to AND EXISTS \
             (SELECT 1 FROM invoices k WHERE k.customer_id = c.id AND k.issued >= :p3_from)"
                .to_string(),
            ParamMisuse,
        ),
        // Final review I1: an outer half never pairs with a pair held inside
        // a sub-query ("since 1 July" is not "in Q3").
        (
            "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
             WHERE i.issued >= :p3_from AND EXISTS \
             (SELECT 1 FROM invoices k WHERE k.customer_id = c.id \
             AND k.issued >= :p3_from AND k.issued < :p3_to)"
                .to_string(),
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
             WHERE i.issued < :p3_to AND EXISTS \
             (SELECT 1 FROM invoices k WHERE k.customer_id = c.id \
             AND k.issued >= :p3_from AND k.issued < :p3_to)"
                .to_string(),
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= :p3_from AND i.amount > \
             (SELECT AVG(k.amount) FROM invoices k WHERE k.issued >= :p3_from \
             AND k.issued < :p3_to)"
                .to_string(),
            ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued < :p3_to AND i.amount > \
             (SELECT AVG(k.amount) FROM invoices k WHERE k.issued >= :p3_from \
             AND k.issued < :p3_to)"
                .to_string(),
            ParamMisuse,
        ),
        // A structural column outside the correlation stays structural.
        (has_invoices("i.id = 5"), LiteralNotAllowed),
        // Another reference to the enclosing block, in any case.
        (has_invoices("C.segment = 'a'"), ConstructNotAllowed),
        (
            has_invoices("i.amount > c.credit_limit"),
            ConstructNotAllowed,
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(refused(&sql), want, "{sql}");
    }
    // R49-4: a RowCount parameter stays in the outermost LIMIT.
    assert_eq!(
        class_of(&has_invoices("i.amount > :p1"), &schema(), &[rc("p1", 5)]),
        ParamMisuse
    );
    // A bound parameter used only inside the sub-query is used.
    let mut ps = no_entity();
    ps[0].bound = Some(Bound::Amount(
        saiife_shield::schema::Decimal::parse_plain("5000").unwrap(),
    ));
    let sql = has_invoices("i.amount > :p2");
    let v = validate(&sql, &schema(), &public(), &ps).unwrap();
    let t =
        saiife_shield::template::parse_template("{int(n)}", &["n".to_string()], &ps, 100).unwrap();
    assert_eq!(
        saiife_shield::template::check_params_covered(&v, &t, &ps),
        Ok(())
    );
}

#[test]
fn correlation_only_on_declared_key_pairs() {
    let mut cases: Vec<String> = [
        "i.amount = c.credit_limit",
        "i.id = c.id",
        "i.customer_id = c.id AND c.id = i.customer_id",
        "i.status = 'open'",
        "i.customer_id = c.id AND i.amount > c.credit_limit",
        "i.customer_id = c.id AND c.segment = 'a'",
    ]
    .iter()
    .map(|w| cust_where(&format!("EXISTS (SELECT 1 FROM invoices i WHERE {w})")))
    .collect();
    // No WHERE at all.
    cases.push(cust_where("EXISTS (SELECT 1 FROM invoices i)"));
    // Two correlations, to two outer sources.
    cases.push(
        "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id \
         WHERE EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = i.id \
         AND p.customer_id = c.id)"
            .to_string(),
    );
    for sql in cases {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn subquery_shape_is_narrow() {
    use ErrorClass::*;
    let corr = "i.customer_id = c.id";
    let ex = |inner: &str| cust_where(&format!("EXISTS ({inner})"));
    let cases: Vec<(String, ErrorClass)> = vec![
        (
            ex(&format!(
                "SELECT 1 FROM invoices i JOIN payments p ON p.invoice_id = i.id WHERE {corr}"
            )),
            ConstructNotAllowed,
        ),
        (
            ex(&format!(
                "SELECT 1 FROM invoices i WHERE {corr} GROUP BY i.status"
            )),
            ConstructNotAllowed,
        ),
        (
            ex(&format!(
                "SELECT 1 FROM invoices i WHERE {corr} HAVING COUNT(*) > 1"
            )),
            ConstructNotAllowed,
        ),
        (
            ex(&format!(
                "SELECT 1 FROM invoices i WHERE {corr} ORDER BY i.amount"
            )),
            ConstructNotAllowed,
        ),
        (
            ex(&format!("SELECT 1 FROM invoices i WHERE {corr} LIMIT 1")),
            ConstructNotAllowed,
        ),
        (
            ex(&format!("SELECT DISTINCT 1 FROM invoices i WHERE {corr}")),
            ConstructNotAllowed,
        ),
        (
            ex(&format!(
                "WITH t AS (SELECT k.id AS id FROM invoices k) \
                 SELECT 1 FROM invoices i WHERE {corr}"
            )),
            ConstructNotAllowed,
        ),
        (
            ex(&format!(
                "SELECT 1 FROM invoices i WHERE {corr} \
                 UNION SELECT 1 FROM payments p WHERE p.customer_id = c.id"
            )),
            ConstructNotAllowed,
        ),
        (
            "WITH t AS (SELECT i.customer_id AS cid FROM invoices i) \
             SELECT COUNT(*) AS n FROM customers c \
             WHERE EXISTS (SELECT 1 FROM t WHERE t.cid = c.id)"
                .to_string(),
            ConstructNotAllowed,
        ),
        (
            ex(&format!("SELECT i.id FROM invoices i WHERE {corr}")),
            ConstructNotAllowed,
        ),
        (
            ex(&format!("SELECT 2 FROM invoices i WHERE {corr}")),
            ConstructNotAllowed,
        ),
        (
            ex(&format!("SELECT COUNT(*) FROM invoices i WHERE {corr}")),
            ConstructNotAllowed,
        ),
        (
            cust_where(&format!(
                "NOT (EXISTS (SELECT 1 FROM invoices i WHERE {corr}))"
            )),
            ConstructNotAllowed,
        ),
        (
            cust_where(&format!(
                "EXISTS (SELECT 1 FROM invoices i WHERE {corr}) OR c.segment = 'a'"
            )),
            ConstructNotAllowed,
        ),
        (
            format!(
                "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city \
                 HAVING EXISTS (SELECT 1 FROM invoices i WHERE {corr})"
            ),
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
             AND EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)"
                .to_string(),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT EXISTS (SELECT 1 FROM invoices i WHERE {corr}) AS x FROM customers c"),
            ConstructNotAllowed,
        ),
        (
            cust_where("c.id IN (SELECT i.customer_id FROM invoices i)"),
            ConstructNotAllowed,
        ),
        (
            cust_where("c.id NOT IN (SELECT i.customer_id FROM invoices i)"),
            ConstructNotAllowed,
        ),
        (
            cust_where("c.id = ANY (SELECT i.customer_id FROM invoices i)"),
            ConstructNotAllowed,
        ),
        (
            ex(&format!(
                "SELECT 1 FROM invoices i WHERE {corr} AND \
                 EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)"
            )),
            TooDeep,
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(refused(&sql), want, "{sql}");
    }
}

#[test]
fn subquery_names_never_collide() {
    use ErrorClass::*;
    let cases: Vec<(String, ErrorClass)> = vec![
        (
            cust_where("EXISTS (SELECT 1 FROM invoices c WHERE c.customer_id = c.id)"),
            ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices JOIN customers c \
             ON c.id = invoices.customer_id WHERE EXISTS \
             (SELECT 1 FROM invoices WHERE invoices.customer_id = c.id)"
                .to_string(),
            ConstructNotAllowed,
        ),
        (
            cust_where(
                "EXISTS (SELECT 1 FROM invoices Customers WHERE Customers.customer_id = c.id)",
            ),
            ConstructNotAllowed,
        ),
        (
            cust_where(
                "EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id \
                 AND credit_limit > 5)",
            ),
            UnknownColumn,
        ),
        (
            cust_where("EXISTS (SELECT 1 FROM sqlite_master m WHERE m.rootpage = c.id)"),
            UnknownTable,
        ),
        (
            cust_where("EXISTS (SELECT 1 FROM \"Invoices\" i WHERE i.customer_id = c.id)"),
            UnknownTable,
        ),
        (
            "WITH invoices AS (SELECT k.customer_id AS customer_id FROM invoices k) \
             SELECT COUNT(*) AS n FROM customers c \
             WHERE EXISTS (SELECT 1 FROM invoices x WHERE x.customer_id = c.id)"
                .to_string(),
            ConstructNotAllowed,
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(refused(&sql), want, "{sql}");
    }
    // A bare inner name resolves to the sub-query's own source.
    let v = ok(&cust_where(
        "EXISTS (SELECT 1 FROM invoices i WHERE customer_id = c.id)",
    ));
    assert!(v.sql.contains("\"_p_i\".\"customer_id\""), "{}", v.sql);
    prepares(&v.sql);
}

#[test]
fn subqueries_count_toward_join_cap() {
    let with = |k: usize| {
        let subs: Vec<String> = (1..=k)
            .map(|n| {
                format!(
                    "NOT EXISTS (SELECT 1 FROM payments p{n} \
                     WHERE p{n}.invoice_id = i.id AND p{n}.amount > {n})"
                )
            })
            .collect();
        format!(
            "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id \
             WHERE {}",
            subs.join(" AND ")
        )
    };
    assert_eq!(refused(&with(4)), ErrorClass::TooManyJoins);
    let v = ok(&with(3));
    assert_eq!(v.subqueries.len(), 3);
    prepares(&v.sql);
}

#[test]
fn contradicting_subqueries_refused() {
    let x = "EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id \
        AND i.status = 'open' AND i.amount > :p2)";
    let swapped = "EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id \
        AND i.amount > :p2 AND i.status = 'open')";
    let more = "EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id \
        AND i.status = 'open' AND i.amount > :p2 AND i.discount IS NULL)";
    for w in [
        format!("{x} AND NOT {x}"),
        format!("{x} AND {x}"),
        format!("{x} AND {swapped}"),
    ] {
        assert_eq!(
            refused(&cust_where(&w)),
            ErrorClass::ConstructNotAllowed,
            "{w}"
        );
    }
    let v = ok(&cust_where(&format!("{x} AND {more}")));
    assert_eq!(v.subqueries.len(), 2);
    assert_ne!(v.subqueries[0].fp, v.subqueries[1].fp);
    prepares(&v.sql);
}

#[test]
fn subquery_tables_are_not_linked() {
    let v = ok(&cust_where(
        "c.id = :p1 AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)",
    ));
    assert_eq!(v.entity_filters.len(), 1);
    assert_eq!(v.entity_filters[0].linked, Vec::<(String, String)>::new());
    assert!(v.count_only);
    prepares(&v.sql);
}

#[test]
fn antijoin_list_is_identifier_output() {
    let ne = "NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
    assert_eq!(
        refused(&format!(
            "SELECT c.first_name, c.last_name FROM customers c WHERE {ne}"
        )),
        ErrorClass::IdentifierOutput
    );
    let v = ok(&format!(
        "SELECT c.city, COUNT(*) AS n FROM customers c WHERE {ne} GROUP BY c.city"
    ));
    prepares(&v.sql);
}

#[test]
fn subquery_in_cte_block() {
    let sql = "WITH t AS (SELECT c.city AS city FROM customers c WHERE NOT EXISTS \
        (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)) \
        SELECT t.city, COUNT(*) AS n FROM t GROUP BY t.city";
    let v = ok(sql);
    assert!(v.subqueries.is_empty(), "{:?}", v.subqueries);
    prepares(&v.sql);
}

#[test]
fn check_side_with_subquery() {
    let c = SelfCheck::Equal {
        a: cust_where("NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)"),
        b: "SELECT COUNT(*) AS n FROM customers c".into(),
    };
    match validate_check(&c, &schema(), &public(), &params()).unwrap() {
        ValidatedCheck::Equal { a, .. } => {
            assert_eq!(a.subqueries.len(), 1);
            prepares(&a.sql);
        }
        other => panic!("{other:?}"),
    }
}

// ---- plan 50 Task 3: uncorrelated scalar sub-queries in comparisons ----

const AVG_K: &str = "(SELECT AVG(k.amount) FROM invoices k)";

fn inv_where(w: &str) -> String {
    format!("SELECT COUNT(*) AS n FROM invoices i WHERE {w}")
}

#[test]
fn scalar_above_average() {
    let v = ok(&inv_where(&format!("i.amount > {AVG_K}")));
    prepares(&v.sql);
    assert_eq!(v.scalars.len(), 1, "{:?}", v.scalars);
    prepares(&v.scalars[0].sql);
    assert!(
        v.scalars[0].sql.starts_with("SELECT AVG("),
        "{}",
        v.scalars[0].sql
    );
    assert!(v.subqueries.is_empty(), "{:?}", v.subqueries);
    assert_eq!(v.scalars[0].fp, "scalar(avg(invoices.amount)|)");
    let flipped = ok(&inv_where(&format!("{AVG_K} < i.amount")));
    assert_eq!(flipped.scalars.len(), 1);
    assert_eq!(flipped.scalars[0].fp, v.scalars[0].fp);
}

#[test]
fn scalar_keeps_block_plain() {
    // The scalar's aggregate does not make the enclosing block aggregate,
    // so the plain `i.status` output needs no GROUP BY.
    let v = ok(&format!(
        "SELECT i.status FROM invoices i WHERE i.amount > {AVG_K}"
    ));
    prepares(&v.sql);
    assert_eq!(v.scalars.len(), 1);
}

#[test]
fn scalar_with_filters_and_params() {
    let sql = inv_where(
        "i.issued >= :p3_from AND i.issued < :p3_to AND i.amount > \
         (SELECT AVG(k.amount) FROM invoices k WHERE k.issued >= :p8_from \
         AND k.issued < :p8_to AND k.status = 'paid')",
    );
    let v = ok(&sql);
    prepares(&v.sql);
    prepares(&v.scalars[0].sql);
    assert!(
        v.params_used.contains(&"p3".to_string()),
        "{:?}",
        v.params_used
    );
    assert!(
        v.params_used.contains(&"p8".to_string()),
        "{:?}",
        v.params_used
    );
    assert_eq!(
        v.scalars[0].fp,
        "scalar(avg(invoices.amount)|invoices.issued < :p8_to;\
         invoices.issued >= :p8_from;invoices.status = 'paid')"
    );
    // An inner half pairs inside the scalar.
    let split = inv_where(
        "i.issued >= :p8_from AND i.amount > \
         (SELECT AVG(k.amount) FROM invoices k WHERE k.issued < :p8_to)",
    );
    assert_eq!(refused(&split), ErrorClass::ParamMisuse);
    // No entity parameter inside.
    let pin =
        inv_where("i.amount > (SELECT AVG(k.amount) FROM invoices k WHERE k.customer_id = :p1)");
    assert_eq!(refused(&pin), ErrorClass::ParamMisuse);
}

#[test]
fn scalar_in_having() {
    let v = ok(&format!(
        "SELECT c.city, SUM(i.amount) AS s FROM invoices i JOIN customers c \
         ON c.id = i.customer_id GROUP BY c.city HAVING SUM(i.amount) > {AVG_K}"
    ));
    prepares(&v.sql);
    assert_eq!(v.scalars.len(), 1);
    prepares(&v.scalars[0].sql);
}

#[test]
fn scalar_over_cte() {
    let v = ok(
        "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS total \
        FROM invoices i GROUP BY i.customer_id) \
        SELECT COUNT(*) AS n FROM t WHERE t.total > (SELECT AVG(u.total) FROM t u)",
    );
    prepares(&v.sql);
    assert_eq!(v.scalars.len(), 1, "{:?}", v.scalars);
    assert!(v.scalars[0].sql.starts_with("WITH"), "{}", v.scalars[0].sql);
    prepares(&v.scalars[0].sql);
    // A scalar inside a CTE block over a base table needs no WITH.
    let v = ok(&format!(
        "WITH t AS (SELECT i.customer_id AS cid FROM invoices i WHERE i.amount > {AVG_K}) \
         SELECT COUNT(*) AS n FROM t"
    ));
    assert_eq!(v.scalars.len(), 1);
    assert!(
        v.scalars[0].sql.starts_with("SELECT"),
        "{}",
        v.scalars[0].sql
    );
    prepares(&v.scalars[0].sql);
}

#[test]
fn scalar_shape_is_narrow() {
    use ErrorClass::*;
    let cmp = |inner: &str| inv_where(&format!("i.amount > ({inner})"));
    let cases: Vec<(String, ErrorClass)> = vec![
        (
            cmp("SELECT AVG(k.amount), MAX(k.amount) FROM invoices k"),
            ConstructNotAllowed,
        ),
        (cmp("SELECT k.amount FROM invoices k"), ConstructNotAllowed),
        (
            cmp("SELECT AVG(k.amount) + 1 FROM invoices k"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT AVG(k.amount) FROM invoices k GROUP BY k.status"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT AVG(k.amount) FROM invoices k JOIN customers x ON x.id = k.customer_id"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT AVG(k.amount) FROM invoices k LIMIT 1"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT AVG(k.amount) FROM invoices k WHERE k.customer_id = i.customer_id"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT AVG(k.amount) FROM invoices k WHERE k.amount > i.amount"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT AVG(i.amount) FROM invoices k"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT date(k.issued) FROM invoices k"),
            ConstructNotAllowed,
        ),
        (
            inv_where(&format!("i.amount = {AVG_K}")),
            ConstructNotAllowed,
        ),
        (
            inv_where(&format!("i.amount <> {AVG_K}")),
            ConstructNotAllowed,
        ),
        (
            inv_where(&format!("{AVG_K} > {AVG_K}")),
            ConstructNotAllowed,
        ),
        (
            format!("SELECT {AVG_K} AS a FROM invoices i"),
            ConstructNotAllowed,
        ),
        (
            format!(
                "SELECT COUNT(*) AS n FROM invoices i JOIN customers c \
                 ON c.id = i.customer_id AND c.credit_limit > {AVG_K}"
            ),
            ConstructNotAllowed,
        ),
        (
            inv_where(&format!("i.amount IN ({AVG_K})")),
            ConstructNotAllowed,
        ),
        (
            inv_where(&format!("i.amount IN (1, {AVG_K})")),
            ConstructNotAllowed,
        ),
        (
            inv_where(&format!("NOT (i.amount > {AVG_K})")),
            ConstructNotAllowed,
        ),
        (
            inv_where(&format!("i.amount > {AVG_K} OR i.status = 'open'")),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT COUNT(DISTINCT k.customer_id) FROM invoices k"),
            ConstructNotAllowed,
        ),
        (
            cmp("SELECT AVG(k.amount) FROM invoices k WHERE k.amount > \
                 (SELECT AVG(m.amount) FROM invoices m)"),
            TooDeep,
        ),
        (
            cust_where(&format!(
                "EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id \
                 AND i.amount > {AVG_K})"
            )),
            TooDeep,
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(refused(&sql), want, "{sql}");
    }
}

#[test]
fn scalar_types() {
    let v = ok(&inv_where(
        "i.issued > (SELECT MAX(k.issued) FROM invoices k)",
    ));
    prepares(&v.sql);
    let v = ok("SELECT COUNT(*) AS n FROM customers c \
        WHERE c.credit_limit > (SELECT COUNT(x.email) FROM customers x)");
    prepares(&v.sql);
    let cases = [
        inv_where("i.status > (SELECT MAX(k.status) FROM invoices k)"),
        inv_where("i.amount > (SELECT MAX(k.issued) FROM invoices k)"),
        inv_where("i.issued > (SELECT MAX(k.amount) FROM invoices k)"),
        inv_where("i.issued > (SELECT COUNT(*) FROM invoices k)"),
        inv_where("i.amount > (SELECT SUM(k.status) FROM invoices k)"),
        inv_where("strftime('%Y', i.issued) > (SELECT MAX(k.issued) FROM invoices k)"),
        "SELECT COUNT(*) AS n FROM customers c WHERE c.id > (SELECT COUNT(*) FROM invoices k)"
            .to_string(),
        inv_where("i.customer_id > (SELECT COUNT(*) FROM invoices k)"),
    ];
    for sql in cases {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // Red-team F-2: MIN / MAX over an Identifier is refused as such, in a
    // scalar sub-query too.
    for sql in [
        "SELECT COUNT(*) AS n FROM customers c \
         WHERE c.credit_limit > (SELECT MAX(x.phone) FROM customers x)",
        "SELECT COUNT(*) AS n FROM customers c \
         WHERE c.credit_limit > (SELECT MIN(x.credit_limit) FROM customers x \
         WHERE x.cpr IS NULL) AND c.city > (SELECT MAX(x.cpr) FROM customers x)",
    ] {
        assert_eq!(refused(sql), ErrorClass::IdentifierOutput, "{sql}");
    }
    // Identifier class (ruling F-j): with `credit_limit` an Identifier, a
    // number, MIN/MAX/SUM/AVG over it is refused although the types match
    // (`identifier_output` since red-team F-2); the COUNTs stay.
    let mut ids = schema();
    ids.tables[0].columns[4].class = ColumnClass::Identifier;
    for f in ["MIN", "MAX", "SUM", "AVG"] {
        let sql = format!(
            "SELECT COUNT(*) AS n FROM invoices i \
             WHERE i.amount > (SELECT {f}(x.credit_limit) FROM customers x)"
        );
        assert_eq!(
            class_of(&sql, &ids, &no_entity()),
            ErrorClass::IdentifierOutput,
            "{sql}"
        );
    }
    for f in ["COUNT(x.credit_limit)", "COUNT(DISTINCT x.credit_limit)"] {
        let sql = format!(
            "SELECT COUNT(*) AS n FROM invoices i \
             WHERE i.amount > (SELECT {f} FROM customers x)"
        );
        assert!(
            validate(&sql, &ids, &public(), &no_entity()).is_ok(),
            "{sql}"
        );
    }
}

#[test]
fn scalar_duplicates_refused() {
    let s1 = AVG_K;
    let s2 = "(SELECT AVG(k.amount) FROM invoices k WHERE k.status = 'paid')";
    assert_eq!(
        refused(&inv_where(&format!("i.amount > {s1} AND i.amount < {s1}"))),
        ErrorClass::ConstructNotAllowed
    );
    // The same scalar written with another alias is the same fingerprint.
    assert_eq!(
        refused(&inv_where(&format!(
            "i.amount > {s1} AND i.discount < (SELECT AVG(m.amount) FROM invoices m)"
        ))),
        ErrorClass::ConstructNotAllowed
    );
    let v = ok(&inv_where(&format!("i.amount > {s1} AND i.amount < {s2}")));
    prepares(&v.sql);
    assert_eq!(v.scalars.len(), 2);
    assert_ne!(v.scalars[0].fp, v.scalars[1].fp);
    // One in a CTE block and the same in the outer block: two blocks.
    let v = ok(&format!(
        "WITH t AS (SELECT i.customer_id AS cid, i.amount AS amt FROM invoices i \
         WHERE i.amount > {s1}) SELECT COUNT(*) AS n FROM t WHERE t.amt < {s1}"
    ));
    assert_eq!(v.scalars.len(), 2);
}

#[test]
fn correlation_case_folded_outer_alias_refused() {
    // Plan 50 T1 review M1: `C.id` names the outer `c` in another case.
    let sql = cust_where("EXISTS (SELECT 1 FROM invoices i WHERE C.id = c.id)");
    assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed);
}

// ---- plan 50 Task 2: the `LEFT JOIN … IS NULL` anti-join (R50-3) ----

const LEFT_INV: &str = "SELECT COUNT(*) AS n FROM customers c \
    LEFT JOIN invoices i ON i.customer_id = c.id";

/// The LEFT form must validate exactly as the `NOT EXISTS` form, except
/// that `cloud_sql` keeps the planner's own text.
fn same_as(left: &str, not_exists: &str, s: &Schema) -> saiife_shield::sql::Validated {
    let ps = ps_for(left);
    let a = match validate(left, s, &public(), &ps) {
        Ok(v) => v,
        Err(e) => panic!("{left}: refused {e:?}"),
    };
    let b = match validate(not_exists, s, &public(), &ps) {
        Ok(v) => v,
        Err(e) => panic!("{not_exists}: refused {e:?}"),
    };
    assert_eq!(a.cloud_sql, left);
    assert_eq!(a.sql, b.sql, "{left}");
    assert_eq!(a.subqueries, b.subqueries, "{left}");
    assert_eq!(a.joins, b.joins, "{left}");
    assert_eq!(a.sources, b.sources, "{left}");
    let mut a2 = a.clone();
    a2.cloud_sql = b.cloud_sql.clone();
    assert_eq!(a2, b, "{left}");
    a
}

#[test]
fn left_antijoin_names_ignore_case_and_on_parens() {
    let s = schema();
    // Final review M1: the rewrite matches the outer side of the key pair
    // ignoring case, and the validator then refuses the case-changed
    // qualifier exactly as it refuses the written NOT EXISTS form.
    assert_eq!(
        refused(
            "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
             ON i.customer_id = C.id WHERE i.customer_id IS NULL"
        ),
        refused(&cust_where(
            "NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = C.id)"
        )),
    );
    // Final review M3: an ON written in parentheses gives the same SQL as
    // the written NOT EXISTS form.
    let v = same_as(
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON (i.customer_id = c.id AND i.status = 'open') WHERE i.customer_id IS NULL",
        &cust_where(
            "NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id \
             AND i.status = 'open')",
        ),
        &s,
    );
    prepares(&v.sql);
}

#[test]
fn left_antijoin_is_not_exists() {
    let s = schema();
    let ne = cust_where("NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)");
    let left = format!("{LEFT_INV} WHERE i.customer_id IS NULL");
    let v = same_as(&left, &ne, &s);
    assert!(v.joins.is_empty(), "{:?}", v.joins);
    assert_eq!(v.sources, vec!["customers".to_string()]);
    assert_eq!(v.subqueries.len(), 1);
    assert_eq!(
        v.subqueries[0].fp,
        "exists(invoices|invoices.customer_id=customers.id|)"
    );
    prepares(&v.sql);
    // LEFT OUTER JOIN, the pair written the other way round, and the
    // conjunct among others.
    same_as(
        "SELECT COUNT(*) AS n FROM customers c LEFT OUTER JOIN invoices i \
         ON i.customer_id = c.id WHERE i.customer_id IS NULL",
        &ne,
        &s,
    );
    same_as(
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON c.id = i.customer_id WHERE i.customer_id IS NULL",
        &cust_where("NOT EXISTS (SELECT 1 FROM invoices i WHERE c.id = i.customer_id)"),
        &s,
    );
    same_as(
        &format!("{LEFT_INV} WHERE c.segment = 'a' AND i.customer_id IS NULL AND c.id = :p1"),
        &cust_where(
            "c.segment = 'a' AND NOT EXISTS (SELECT 1 FROM invoices i \
             WHERE i.customer_id = c.id) AND c.id = :p1",
        ),
        &s,
    );
    // R-only ON conjuncts move into the sub-query.
    let v = same_as(
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id AND i.status = 'open' WHERE i.customer_id IS NULL",
        &cust_where(
            "NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id \
             AND i.status = 'open')",
        ),
        &s,
    );
    prepares(&v.sql);
    // Grouped by an outer column.
    same_as(
        "SELECT c.city, COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id WHERE i.customer_id IS NULL GROUP BY c.city",
        "SELECT c.city, COUNT(*) AS n FROM customers c WHERE NOT EXISTS \
         (SELECT 1 FROM invoices i WHERE i.customer_id = c.id) GROUP BY c.city",
        &s,
    );
    // Under the aliased schema (cloud names `clients`, `town`).
    let al = aliased_schema();
    let v = same_as(
        "SELECT k.town, COUNT(*) AS n FROM clients k LEFT JOIN invoices i \
         ON i.customer_id = k.id WHERE i.customer_id IS NULL GROUP BY k.town",
        "SELECT k.town, COUNT(*) AS n FROM clients k WHERE NOT EXISTS \
         (SELECT 1 FROM invoices i WHERE i.customer_id = k.id) GROUP BY k.town",
        &al,
    );
    assert_eq!(v.sources, vec!["customers".to_string()]);
    prepares(&v.sql);
}

#[test]
fn left_join_right_side_used_elsewhere_refused() {
    let w = "WHERE i.customer_id IS NULL";
    for sql in [
        format!(
            "SELECT COUNT(i.id) AS n FROM customers c LEFT JOIN invoices i \
             ON i.customer_id = c.id {w}"
        ),
        format!(
            "SELECT SUM(i.amount) AS s FROM customers c LEFT JOIN invoices i \
             ON i.customer_id = c.id {w}"
        ),
        format!("{LEFT_INV} {w} AND i.status = 'open'"),
        format!("{LEFT_INV} WHERE i.status = 'open' AND i.customer_id IS NULL"),
        format!(
            "SELECT i.status, COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
             ON i.customer_id = c.id {w} GROUP BY i.status"
        ),
        format!(
            "SELECT c.city, COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
             ON i.customer_id = c.id {w} GROUP BY c.city ORDER BY i.amount"
        ),
        format!(
            "SELECT c.city, COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
             ON i.customer_id = c.id {w} GROUP BY c.city HAVING MAX(i.amount) > 5"
        ),
        format!("{LEFT_INV} JOIN payments p ON p.invoice_id = i.id {w}"),
        format!("{LEFT_INV} {w} AND status = 'open'"),
        format!("{LEFT_INV} {w} AND (I.status = 'open')"),
        format!(
            "{LEFT_INV} {w} AND EXISTS (SELECT 1 FROM payments p \
             WHERE p.customer_id = c.id AND p.amount > i.amount)"
        ),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn left_join_without_anti_shape_refused() {
    let wq = "WITH t AS (SELECT k.customer_id AS cid FROM invoices k) ";
    for sql in [
        LEFT_INV.to_string(),
        "SELECT c.id FROM customers c LEFT JOIN invoices i ON i.customer_id = c.id".into(),
        format!("{LEFT_INV} WHERE c.segment = 'a'"),
        format!("{LEFT_INV} WHERE i.customer_id IS NOT NULL"),
        format!("{LEFT_INV} WHERE i.amount IS NULL"),
        format!("{LEFT_INV} WHERE i.customer_id IS NULL OR c.segment = 'a'"),
        format!("{LEFT_INV} WHERE i.customer_id IS NULL AND i.customer_id IS NULL"),
        format!("{LEFT_INV} WHERE i.customer_id IS NULL AND i.id IS NULL"),
        format!(
            "{wq}SELECT COUNT(*) AS n FROM customers c LEFT JOIN t ON t.cid = c.id \
             WHERE t.cid IS NULL"
        ),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.amount = c.credit_limit WHERE i.amount IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.amount = c.credit_limit WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c RIGHT JOIN invoices i \
         ON i.customer_id = c.id WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c FULL JOIN invoices i \
         ON i.customer_id = c.id WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = id WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON customer_id = c.id WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id WHERE customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         USING (id) WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c NATURAL LEFT JOIN invoices i \
         WHERE i.customer_id IS NULL"
            .into(),
        // Two correlations, an ON to no earlier source, a name collision.
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id AND i.id = c.id WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = x.id WHERE i.customer_id IS NULL"
            .into(),
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices C \
         ON C.customer_id = c.id WHERE C.customer_id IS NULL"
            .into(),
        // The parent direction (`NOT EXISTS` with R the key side).
        "SELECT COUNT(*) AS n FROM invoices i LEFT JOIN customers c \
         ON c.id = i.customer_id WHERE c.id IS NULL"
            .into(),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn left_antijoin_masking_routes_stay_closed() {
    for sql in [
        "SELECT SUM(COALESCE(i.amount, 0)) AS owed FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id WHERE c.id = :p1",
        "SELECT SUM(COALESCE(i.amount, 0)) AS owed FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id WHERE i.customer_id IS NULL",
        "SELECT c.city, COUNT(i.id) AS n FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id GROUP BY c.city",
        // Identifier output is still judged, but the LEFT shape is refused
        // first, before the projection walk (T1->T2 note).
        "SELECT c.first_name FROM customers c LEFT JOIN invoices i \
         ON i.customer_id = c.id",
    ] {
        assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn left_antijoin_after_inner_join() {
    let sql = "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
        LEFT JOIN payments p ON p.invoice_id = i.id WHERE p.invoice_id IS NULL";
    let v = same_as(
        sql,
        "SELECT COUNT(*) AS n FROM customers c JOIN invoices i ON i.customer_id = c.id \
         WHERE NOT EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)",
        &schema(),
    );
    assert_eq!(v.joins.len(), 1);
    assert_eq!(v.subqueries.len(), 1);
    assert_eq!(v.subqueries[0].outer, 1);
    assert!(!v.subqueries[0].parent);
    assert_eq!(v.subqueries[0].table, "payments");
    prepares(&v.sql);
    // A LEFT anti-join before an inner join, and two of them.
    let v = same_as(
        "SELECT COUNT(*) AS n FROM invoices i LEFT JOIN payments p ON p.invoice_id = i.id \
         JOIN customers c ON c.id = i.customer_id WHERE p.invoice_id IS NULL",
        "SELECT COUNT(*) AS n FROM invoices i JOIN customers c ON c.id = i.customer_id \
         WHERE NOT EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)",
        &schema(),
    );
    assert_eq!(v.joins.len(), 1);
    let v = same_as(
        "SELECT COUNT(*) AS n FROM customers c LEFT JOIN invoices i ON i.customer_id = c.id \
         LEFT JOIN payments p ON p.customer_id = c.id \
         WHERE i.customer_id IS NULL AND p.customer_id IS NULL",
        &cust_where(
            "NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id) \
             AND NOT EXISTS (SELECT 1 FROM payments p WHERE p.customer_id = c.id)",
        ),
        &schema(),
    );
    assert_eq!(v.subqueries.len(), 2);
    prepares(&v.sql);
}

// ---- plan 50 Task 8: a ratio of two scalar sub-queries in the outermost SELECT ----

const PAID_K: &str = "(SELECT COUNT(*) FROM invoices k WHERE k.status = 'paid')";
const ALL_K: &str = "(SELECT COUNT(*) FROM invoices k)";

#[test]
fn scalar_ratio_output() {
    let v = ok(&format!("SELECT {PAID_K} / {ALL_K} AS share"));
    prepares(&v.sql);
    // F-b: the left operand renders cast to REAL (never integer division).
    assert!(
        v.sql.starts_with("SELECT CAST((SELECT COUNT(*) FROM "),
        "{}",
        v.sql
    );
    assert!(
        v.sql.contains(" AS REAL) / (SELECT COUNT(*) FROM "),
        "{}",
        v.sql
    );
    // R9: both operands are listed for the calculator's null guard.
    assert_eq!(v.scalars.len(), 2, "{:?}", v.scalars);
    for s in &v.scalars {
        prepares(&s.sql);
    }
    assert_eq!(v.output_columns(), vec!["share".to_string()]);
    assert_eq!(v.aggregates_nullable, vec![0]);
    assert!(!v.count_only);
    assert!(v.sources.is_empty() && v.joins.is_empty());
    assert!(v.entity_filters.is_empty() && v.subqueries.is_empty());
    // Sums with filters and a range, two outputs.
    let v = ok(
        "SELECT (SELECT SUM(k.amount) FROM invoices k WHERE k.status = 'paid' \
         AND k.issued >= :p3_from AND k.issued < :p3_to) / (SELECT SUM(k.amount) \
         FROM invoices k WHERE k.issued >= :p3_from AND k.issued < :p3_to) AS share, \
         (SELECT COUNT(*) FROM customers c WHERE c.city = :p4) / \
         (SELECT COUNT(*) FROM customers c) AS city_share",
    );
    prepares(&v.sql);
    assert_eq!(v.scalars.len(), 4);
    // `S / S` has the same leaves on both sides.
    for sql in [
        format!("SELECT {ALL_K} / {ALL_K} AS share"),
        format!("SELECT {PAID_K} / {PAID_K} AS share"),
        format!("SELECT {PAID_K} - {PAID_K} AS d"),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // Final review (T8 M1): only the share `/` between two scalars.
    for sql in [
        format!("SELECT {PAID_K} - {ALL_K} AS d"),
        format!("SELECT {PAID_K} + {ALL_K} AS d"),
        format!("SELECT {PAID_K} * {ALL_K} AS d"),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // Two outputs with one fingerprint.
    assert_eq!(
        refused(&format!(
            "SELECT {PAID_K} / {ALL_K} AS a, {PAID_K} / {ALL_K} AS b"
        )),
        ErrorClass::ConstructNotAllowed
    );
    for sql in [
        // A scalar output alone.
        format!("SELECT {ALL_K} AS n"),
        format!("SELECT ({ALL_K}) AS n"),
        // Beside a plain aggregate or a constant, or with no FROM-less block.
        format!("SELECT {PAID_K} / {ALL_K} AS share, COUNT(*) AS n"),
        format!("SELECT {PAID_K} / {ALL_K} AS share FROM invoices i"),
        format!("SELECT COUNT(*) AS n, {PAID_K} / {ALL_K} AS share FROM invoices i"),
        format!("SELECT COUNT(*) / {ALL_K} AS share FROM invoices i"),
        // Two operators, or a nested operand.
        format!("SELECT ({PAID_K} - {ALL_K}) / {ALL_K} AS g"),
        format!("SELECT {PAID_K} / {ALL_K} - {PAID_K} AS g"),
        // The block adds nothing around the ratio.
        format!("SELECT DISTINCT {PAID_K} / {ALL_K} AS share"),
        format!("SELECT {PAID_K} / {ALL_K} AS share ORDER BY share"),
        format!("SELECT {PAID_K} / {ALL_K} AS share LIMIT 1"),
        format!("SELECT {PAID_K} / {ALL_K} AS share GROUP BY share"),
        format!("SELECT {PAID_K} / {ALL_K} AS share HAVING share > 1"),
        // A scalar operand in a CTE.
        format!("WITH t AS (SELECT {PAID_K} / {ALL_K} AS share) SELECT t.share FROM t"),
        format!(
            "WITH t AS (SELECT i.status AS s, COUNT(*) / {ALL_K} AS share FROM invoices i \
             GROUP BY i.status) SELECT t.s, t.share FROM t"
        ),
        // A scalar inside an aggregate or a WHERE equality is no operand.
        format!("SELECT COUNT(*) AS n FROM invoices i WHERE i.amount = {PAID_K} / {ALL_K}"),
        // A correlated operand.
        "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.customer_id = c.id) / \
         (SELECT COUNT(*) FROM invoices k) AS share"
            .to_string(),
    ] {
        let class = refused(&sql);
        assert!(
            matches!(
                class,
                ErrorClass::ConstructNotAllowed | ErrorClass::UnknownColumn
            ),
            "{sql}: {class:?}"
        );
    }
    // These name no column outside a scalar: construct_not_allowed exactly.
    for sql in [
        format!("SELECT {ALL_K} AS n"),
        format!("SELECT {PAID_K} / {ALL_K} AS share FROM invoices i"),
        format!("SELECT ({PAID_K} - {ALL_K}) / {ALL_K} AS g"),
        format!("WITH t AS (SELECT {PAID_K} / {ALL_K} AS share) SELECT t.share FROM t"),
        format!("SELECT {PAID_K} / {ALL_K} AS share ORDER BY share"),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // An unnamed ratio needs its alias; a scalar over DATE is no operand;
    // the scalars keep R50-4's rules (no alias inside, no JOIN, depth 1).
    for sql in [
        format!("SELECT {PAID_K} / {ALL_K}"),
        "SELECT (SELECT MAX(k.issued) FROM invoices k) / (SELECT COUNT(*) FROM invoices k) AS x"
            .to_string(),
        "SELECT (SELECT COUNT(*) AS n FROM invoices k) / (SELECT SUM(k.amount) FROM invoices k) \
         AS x"
            .to_string(),
        "SELECT (SELECT SUM(k.amount) FROM invoices k JOIN customers c ON c.id = k.customer_id) \
         / (SELECT SUM(k.amount) FROM invoices k) AS x"
            .to_string(),
        "SELECT (SELECT COUNT(DISTINCT k.customer_id) FROM invoices k) / \
         (SELECT COUNT(*) FROM customers c) AS x"
            .to_string(),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // An entity parameter inside a scalar stays refused (R50-1).
    class_of(
        "SELECT (SELECT COUNT(*) FROM invoices k WHERE k.customer_id = :p1) / \
         (SELECT COUNT(*) FROM invoices k) AS x",
        &schema(),
        &params(),
    );
}

/// Final review M4: the ratio of two scalars over a CTE; both guard SQLs
/// carry the method's `WITH`.
#[test]
fn scalar_ratio_over_cte() {
    let v = ok(
        "WITH t AS (SELECT i.customer_id AS cid, SUM(i.amount) AS tot FROM invoices i \
         GROUP BY i.customer_id) \
         SELECT (SELECT COUNT(*) FROM t u WHERE u.tot > :p2) / (SELECT COUNT(*) FROM t u) \
         AS share",
    );
    prepares(&v.sql);
    assert_eq!(v.scalars.len(), 2, "{:?}", v.scalars);
    for s in &v.scalars {
        assert!(s.sql.starts_with("WITH"), "{}", s.sql);
        prepares(&s.sql);
    }
    assert_eq!(v.output_columns(), vec!["share".to_string()]);
}

/// Final review M5: a scalar sub-query outside a WHERE / HAVING comparison
/// or the FROM-less share is refused, so a later `term` arm cannot open
/// these placements silently.
#[test]
fn scalar_placements_refused() {
    for sql in [
        // GROUP BY.
        format!("SELECT i.status, COUNT(*) AS n FROM invoices i GROUP BY i.status, {AVG_K}"),
        // ORDER BY.
        format!(
            "SELECT i.status, COUNT(*) AS n FROM invoices i GROUP BY i.status ORDER BY {AVG_K}"
        ),
        format!("SELECT i.id, i.amount FROM invoices i ORDER BY {AVG_K} LIMIT 5"),
        // The SELECT list of a block with a FROM.
        format!("SELECT {AVG_K} AS a FROM invoices i"),
        format!("SELECT i.status, {AVG_K} AS a FROM invoices i"),
        format!("SELECT COUNT(*) AS n, {AVG_K} AS a FROM invoices i"),
        // A CTE projection.
        format!("WITH t AS (SELECT {AVG_K} AS a) SELECT t.a FROM t"),
        format!(
            "WITH t AS (SELECT i.customer_id AS cid, {AVG_K} AS a FROM invoices i) \
             SELECT COUNT(*) AS n FROM t"
        ),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

// ---- plan 49 T8 (R49-6, owner decision D1): hidden identifier outputs ----

fn masked_ok(sql: &str, s: &Schema) -> saiife_shield::sql::Validated {
    let o = ValidateOpts {
        mask_identifiers: true,
    };
    match validate_opts(sql, s, &public(), &ps_for(sql), o) {
        Ok(v) => {
            prepares(&v.sql);
            v
        }
        Err(e) => panic!("{sql}: refused with masking {e:?}"),
    }
}

fn masked_class(sql: &str, s: &Schema) -> ErrorClass {
    let o = ValidateOpts {
        mask_identifiers: true,
    };
    match validate_opts(sql, s, &public(), &ps_for(sql), o) {
        Ok(v) => panic!("{sql}: accepted with masking as {}", v.sql),
        Err(e) => e.class,
    }
}

const TOP_NAMES: &str = "SELECT c.first_name, c.last_name, SUM(i.amount) AS s FROM invoices i \
    JOIN customers c ON c.id = i.customer_id GROUP BY c.id, c.first_name, c.last_name \
    ORDER BY s DESC LIMIT 5";

#[test]
fn only_plain_identifier_columns_mask() {
    use ErrorClass::IdentifierOutput;
    // A plain Identifier column (by origin) is a masked output.
    let v = masked_ok(TOP_NAMES, &schema());
    assert_eq!(v.masked, vec![0, 1]);
    assert_eq!(
        v.masked_origins,
        vec![
            "customers.first_name".to_string(),
            "customers.last_name".to_string()
        ]
    );
    for (sql, want) in [
        ("SELECT c.cpr FROM customers c WHERE c.id = :p1", vec![0]),
        (
            "SELECT c.city, c.email FROM customers c WHERE c.city = :p4 ORDER BY c.city",
            vec![1],
        ),
        (
            "WITH t AS (SELECT c.email AS e FROM customers c) SELECT t.e FROM t",
            vec![0],
        ),
    ] {
        assert_eq!(masked_ok(sql, &schema()).masked, want, "{sql}");
    }
    // Anything else R45-13 refuses stays refused, masking or not.
    let not_plain = [
        "SELECT MIN(c.cpr) AS m FROM customers c",
        "SELECT substr(c.email, 1, 3) AS x FROM customers c",
        "SELECT c.cpr || '' AS x FROM customers c",
        "SELECT date(c.cpr) AS d FROM customers c",
        "SELECT lower(c.email) AS x FROM customers c",
        "WITH t AS (SELECT c.cpr AS k FROM customers c) SELECT MAX(t.k) AS m FROM t",
    ];
    for sql in not_plain {
        assert_eq!(masked_class(sql, &schema()), IdentifierOutput, "{sql}");
    }
    // Without masking all four of the brief are refused as today.
    for sql in [TOP_NAMES].into_iter().chain(not_plain.into_iter().take(3)) {
        assert_eq!(refused(sql), IdentifierOutput, "{sql}");
    }
    // `validate` is masking off; nothing is masked in a plain method.
    let v = ok(BALANCE);
    assert!(v.masked.is_empty() && v.masked_origins.is_empty());
    assert!(masked_ok(BALANCE, &schema()).masked.is_empty());
    // A key or FK classed Identifier is structural, never a masked output.
    let k = ident_keys();
    for sql in [
        "SELECT c.id FROM customers c",
        "SELECT i.customer_id, SUM(i.amount) AS s FROM invoices i GROUP BY i.customer_id",
    ] {
        assert_eq!(masked_class(sql, &k), IdentifierOutput, "{sql}");
    }
    // A masked output is not an ORDER BY key: the label order would show
    // the values' order.
    for sql in [
        "SELECT c.email AS contact FROM customers c ORDER BY contact",
        "SELECT c.first_name FROM customers c ORDER BY c.first_name",
    ] {
        assert_eq!(masked_class(sql, &schema()), IdentifierOutput, "{sql}");
    }
    // A self-check is never masked.
    let c = saiife_shield::plan::SelfCheck::Equal {
        a: "SELECT c.cpr FROM customers c WHERE c.id = 1".into(),
        b: "SELECT COUNT(*) AS n FROM customers c".into(),
    };
    assert!(validate_check(&c, &schema(), &public(), &no_entity()).is_err());
}

#[test]
fn masked_needs_key_grouping() {
    use ErrorClass::IdentifierOutput;
    // Grouped by the names without the key: two namesakes would be summed
    // into one row.
    let no_key = "SELECT c.first_name, c.last_name, SUM(i.amount) AS s FROM invoices i \
        JOIN customers c ON c.id = i.customer_id GROUP BY c.first_name, c.last_name";
    assert_eq!(masked_class(no_key, &schema()), IdentifierOutput);
    // With the entity key grouped: one row per customer.
    let keyed = "SELECT c.first_name, c.last_name, SUM(i.amount) AS s FROM invoices i \
        JOIN customers c ON c.id = i.customer_id GROUP BY c.id, c.first_name, c.last_name";
    assert_eq!(masked_ok(keyed, &schema()).masked, vec![0, 1]);
    // Or the entity pinned by its key parameter.
    let pinned = "SELECT c.first_name, SUM(i.amount) AS s FROM invoices i \
        JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1";
    assert_eq!(masked_ok(pinned, &schema()).masked, vec![0]);
    // A CTE column that is not a plain column (`MAX(c.email) AS m`) is not
    // plain by origin.
    let cte_max = "WITH x AS (SELECT c.city AS city, MAX(c.email) AS m FROM customers c \
        GROUP BY c.city) SELECT x.m FROM x";
    assert_eq!(masked_class(cte_max, &schema()), IdentifierOutput);
    // A CTE that groups by the name without the key merged namesakes.
    let cte_names = "WITH x AS (SELECT c.first_name AS f, SUM(i.amount) AS s FROM invoices i \
        JOIN customers c ON c.id = i.customer_id GROUP BY c.first_name) SELECT x.f, x.s FROM x";
    assert_eq!(masked_class(cte_names, &schema()), IdentifierOutput);
    // DISTINCT merges namesakes too.
    assert_eq!(
        masked_class("SELECT DISTINCT c.first_name FROM customers c", &schema()),
        IdentifierOutput
    );
    // The key grouped through the CTE that carries the name.
    let cte_keyed = "WITH x AS (SELECT c.id AS cid, c.first_name AS f, SUM(i.amount) AS s \
        FROM invoices i JOIN customers c ON c.id = i.customer_id \
        GROUP BY c.id, c.first_name) SELECT x.f, x.s FROM x";
    assert_eq!(masked_ok(cte_keyed, &schema()).masked, vec![0]);
    // A non-aggregating list is one row per record (R50-5 anti-join list).
    let list = "SELECT c.first_name, c.last_name FROM customers c WHERE c.city = :p4 \
        AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.customer_id = c.id)";
    assert_eq!(masked_ok(list, &schema()).masked, vec![0, 1]);
}

// ---- plan 51 T1: declared row keys as key sides (R51-1) ----

/// `schema()` without the `invoices` entity, `invoices.id` a declared row
/// key, and its key pair with `payments.invoice_id` declared by hand (row
/// keys have no naming convention).
fn row_key_schema() -> Schema {
    use saiife_shield::schema::RowKey;
    let mut s = schema();
    s.entities.retain(|e| e.table != "invoices");
    s.row_keys = vec![RowKey {
        table: "invoices".into(),
        column: "id".into(),
    }];
    s.joins = s.conventional_joins();
    s.joins.push(KeyJoin {
        entity: "invoices".into(),
        key: "id".into(),
        table: "payments".into(),
        column: "invoice_id".into(),
    });
    s.joins.sort();
    s
}

fn row_key_ok(sql: &str, s: &Schema) -> saiife_shield::sql::Validated {
    match validate(sql, s, &public(), &ps_for(sql)) {
        Ok(v) => v,
        Err(e) => panic!("{sql}: refused {e:?}"),
    }
}

const ROW_KEY_PAID: &str = "SELECT SUM(p.amount) AS paid FROM payments p \
    JOIN invoices i ON i.id = p.invoice_id \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1";

#[test]
fn row_key_pairs_join() {
    let s = row_key_schema();
    let v = row_key_ok(ROW_KEY_PAID, &s);
    assert_eq!(v.entity_filters.len(), 1);
    assert_eq!(
        v.entity_filters[0].linked,
        vec![("invoices".to_string(), "customer_id".to_string())],
        "a row-key link never enters `linked`"
    );
    // The same method without the declared payments pair.
    let mut s2 = row_key_schema();
    s2.joins
        .retain(|j| j.table != "payments" || j.entity != "invoices");
    assert_eq!(
        class_of(ROW_KEY_PAID, &s2, &ps_for(ROW_KEY_PAID)),
        ErrorClass::ConstructNotAllowed
    );
}

#[test]
fn row_key_column_is_structural() {
    let s = row_key_schema();
    let q = |item: &str, wh: &str| {
        format!(
            "SELECT {item} AS n FROM invoices i JOIN customers c ON c.id = i.customer_id \
             WHERE c.id = :p1{wh}"
        )
    };
    let c = |sql: &str| class_of(sql, &s, &ps_for(sql));
    assert_eq!(
        c(&q("COUNT(*)", " AND i.id > 5")),
        ErrorClass::LiteralNotAllowed
    );
    assert_eq!(c(&q("COUNT(i.id)", "")), ErrorClass::ConstructNotAllowed);
    row_key_ok(&q("COUNT(DISTINCT i.id)", ""), &s);
}

#[test]
fn row_key_correlation() {
    let s = row_key_schema();
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE NOT EXISTS \
               (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)";
    let v = row_key_ok(sql, &s);
    assert!(
        matches!(
            v.subqueries.as_slice(),
            [SubQuery {
                negated: true,
                parent: false,
                ..
            }]
        ),
        "{:?}",
        v.subqueries
    );
    // Without the row key and its pair the correlation is refused.
    let mut none = row_key_schema();
    none.row_keys.clear();
    assert_eq!(
        class_of(sql, &none, &ps_for(sql)),
        ErrorClass::ConstructNotAllowed
    );
}

/// `key_pair` itself refuses a declared join whose key side is neither an
/// entity key nor a row key, even when it is in `schema.joins`.
#[test]
fn undeclared_key_side_refused() {
    let mut s = row_key_schema();
    s.row_keys.clear();
    assert!(!s.is_key_side("invoices", "id"));
    assert_eq!(
        class_of(ROW_KEY_PAID, &s, &ps_for(ROW_KEY_PAID)),
        ErrorClass::ConstructNotAllowed
    );
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE NOT EXISTS \
               (SELECT 1 FROM payments p WHERE p.invoice_id = i.id)";
    assert_eq!(
        class_of(sql, &s, &ps_for(sql)),
        ErrorClass::ConstructNotAllowed
    );
}

// ---- plan 51 T2: the balance shape (R51-2, R51-3) ----

/// The canonical balance method (Fixed values `BAL`).
const BAL: &str = "WITH pd AS (SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
    FROM payments p GROUP BY p.invoice_id) \
    SELECT SUM(i.amount) - COALESCE(SUM(pd.paid), 0) AS owed FROM invoices i \
    JOIN customers c ON c.id = i.customer_id LEFT JOIN pd ON pd.invoice_id = i.id \
    WHERE c.id = :p1 AND i.status = 'open'";

/// `BAL`'s child CTE body, balance item and FROM … WHERE.
const BAL_CTE: &str = "SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid \
    FROM payments p GROUP BY p.invoice_id";
const BAL_ITEM: &str = "SUM(i.amount) - COALESCE(SUM(pd.paid), 0) AS owed";
const BAL_REST: &str = "FROM invoices i JOIN customers c ON c.id = i.customer_id \
    LEFT JOIN pd ON pd.invoice_id = i.id WHERE c.id = :p1 AND i.status = 'open'";

/// `BAL` with its CTE body, its SELECT list and its FROM … replaced.
fn bal(cte: &str, items: &str, rest: &str) -> String {
    format!("WITH pd AS ({cte}) SELECT {items} {rest}")
}

#[test]
fn balance_validates() {
    use saiife_shield::sql::Balance;
    assert_eq!(bal(BAL_CTE, BAL_ITEM, BAL_REST), BAL);
    let v = ok(BAL);
    prepares(&v.sql);
    assert_eq!(
        v.balance,
        Some(Balance {
            output: 0,
            parent: ("invoices".into(), "amount".into()),
            parent_source: 0,
            child: ("payments".into(), "amount".into()),
            child_fk: "invoice_id".into(),
            cte: "pd".into(),
            guards: [
                "SELECT 1 FROM \"invoices\" WHERE \"amount\" IS NULL LIMIT 1".into(),
                "SELECT 1 FROM \"payments\" WHERE \"amount\" IS NULL LIMIT 1".into(),
            ],
            parent_zero: false,
        })
    );
    assert!(
        v.sql
            .contains("SUM(\"_p_i\".\"amount\") - COALESCE(SUM(\"_p_pd\".\"paid\"), 0)"),
        "{}",
        v.sql
    );
    assert!(v.sql.contains(", 0)"), "{}", v.sql);
    assert_eq!(v.output_columns(), vec!["owed".to_string()]);
    assert_eq!(
        v.entity_filters[0].linked,
        vec![("invoices".to_string(), "customer_id".to_string())],
        "payments are never part of the existence check"
    );
    assert_eq!(v.aggregates_nullable, vec![0]);
    assert!(!v.count_only);
    assert_eq!(v.joins.len(), 2);
    assert!(v.joins[0].fan);
    assert_eq!(
        (v.joins[1].key, v.joins[1].fk, v.joins[1].fan),
        (0, 2, false)
    );
    assert_eq!(v.joins[1].fk_table, "pd");
    assert_eq!(v.sources, vec!["invoices", "customers", "pd"]);
    // A method without the balance has none.
    assert_eq!(ok(BALANCE).balance, None);
    // Declared row key `invoices.id` with its declared payments pair.
    let s = row_key_schema();
    let v = row_key_ok(BAL, &s);
    prepares(&v.sql);
    assert!(v.balance.is_some());
    assert_eq!(
        v.entity_filters[0].linked,
        vec![("invoices".to_string(), "customer_id".to_string())]
    );
}

#[test]
fn balance_variants_ok() {
    let rest_no_pin = "FROM invoices i JOIN customers c ON c.id = i.customer_id \
        LEFT JOIN pd ON pd.invoice_id = i.id WHERE i.status = 'open'";
    let cases = [
        bal(
            BAL_CTE,
            BAL_ITEM,
            &BAL_REST.replace("LEFT JOIN", "LEFT OUTER JOIN"),
        ),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &BAL_REST.replace("pd.invoice_id = i.id", "i.id = pd.invoice_id"),
        ),
        bal(
            "SELECT SUM(p.amount) AS paid, p.invoice_id AS invoice_id FROM payments p \
             GROUP BY p.invoice_id",
            BAL_ITEM,
            BAL_REST,
        ),
        bal(
            "SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid FROM payments p \
             WHERE p.paid >= :p3_from AND p.paid < :p3_to GROUP BY p.invoice_id",
            BAL_ITEM,
            BAL_REST,
        ),
        bal(BAL_CTE, &format!("{BAL_ITEM}, COUNT(*) AS n"), BAL_REST),
        bal(
            BAL_CTE,
            &format!("c.city, {BAL_ITEM}"),
            &format!("{rest_no_pin} GROUP BY c.city"),
        ),
        bal(
            BAL_CTE,
            BAL_ITEM,
            "FROM invoices i LEFT JOIN pd ON pd.invoice_id = i.id WHERE i.status = 'open'",
        ),
    ];
    for sql in &cases {
        let v = ok(sql);
        prepares(&v.sql);
        assert!(v.balance.is_some(), "{sql}");
        assert!(
            v.sql.contains(" - COALESCE(SUM(\"_p_pd\".\"paid\"), 0)"),
            "{}",
            v.sql
        );
    }
    assert!(!ok(&cases[0]).sql.contains("OUTER"), "canonical LEFT JOIN");
    assert!(ok(&cases[3]).params_used.contains(&"p3".to_string()));
    assert_eq!(ok(&cases[4]).aggregates_nullable, vec![0]);
    assert_eq!(ok(&cases[5]).balance.unwrap().output, 1);
    let v = ok(&cases[6]);
    assert!(v.entity_filters.is_empty());
    assert_eq!(v.joins.len(), 1);
    assert!(!v.joins[0].fan);
}

/// Review Focus 1: a child joined directly counts the parent once per
/// child row.
#[test]
fn direct_child_join_refused() {
    for sql in [
        "SELECT SUM(i.amount) - COALESCE(SUM(p.amount), 0) AS owed FROM invoices i \
         JOIN customers c ON c.id = i.customer_id LEFT JOIN payments p ON p.invoice_id = i.id \
         WHERE c.id = :p1"
            .to_string(),
        "SELECT SUM(i.amount) - SUM(p.amount) AS owed FROM invoices i \
         JOIN customers c ON c.id = i.customer_id JOIN payments p ON p.invoice_id = i.id \
         WHERE c.id = :p1"
            .to_string(),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &BAL_REST.replace(" WHERE", " JOIN payments q ON q.invoice_id = i.id WHERE"),
        ),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn child_cte_must_be_per_key_sum() {
    let item = "p.invoice_id AS invoice_id";
    let cases = [
        format!(
            "SELECT {item}, SUM(p.amount) AS paid FROM payments p GROUP BY p.invoice_id, p.paid"
        ),
        format!("SELECT {item}, SUM(p.amount) AS paid FROM payments p GROUP BY p.customer_id"),
        format!(
            "SELECT {item}, SUM(p.amount) AS paid FROM payments p GROUP BY p.invoice_id \
             HAVING SUM(p.amount) > 0"
        ),
        format!(
            "SELECT {item}, SUM(DISTINCT p.amount) AS paid FROM payments p GROUP BY p.invoice_id"
        ),
        format!("SELECT {item}, AVG(p.amount) AS paid FROM payments p GROUP BY p.invoice_id"),
        format!("SELECT {item}, MAX(p.amount) AS paid FROM payments p GROUP BY p.invoice_id"),
        format!("SELECT {item}, COUNT(*) AS paid FROM payments p GROUP BY p.invoice_id"),
        format!(
            "SELECT {item}, SUM(p.amount) AS paid, MAX(p.paid) AS last FROM payments p \
             GROUP BY p.invoice_id"
        ),
        format!(
            "SELECT {item}, SUM(p.amount) AS paid FROM payments p \
             JOIN invoices k ON k.id = p.invoice_id GROUP BY p.invoice_id"
        ),
        format!(
            "SELECT DISTINCT {item}, SUM(p.amount) AS paid FROM payments p GROUP BY p.invoice_id"
        ),
        format!("SELECT {item}, SUM(p.customer_id) AS paid FROM payments p GROUP BY p.invoice_id"),
    ];
    for cte in &cases {
        let sql = bal(cte, BAL_ITEM, BAL_REST);
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // Over another CTE.
    let sql = format!(
        "WITH q AS (SELECT p.invoice_id AS invoice_id, p.amount AS amount FROM payments p), \
         pd AS (SELECT q.invoice_id AS invoice_id, SUM(q.amount) AS paid FROM q \
         GROUP BY q.invoice_id) SELECT {BAL_ITEM} {BAL_REST}"
    );
    assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    // Grouped by a key side (customers.id), not an FK side.
    let sql = bal(
        "SELECT k.id AS id, SUM(k.credit_limit) AS paid FROM customers k GROUP BY k.id",
        BAL_ITEM,
        &BAL_REST.replace("pd.invoice_id = i.id", "pd.id = i.customer_id"),
    );
    assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
}

#[test]
fn balance_join_needs_declared_pair() {
    for on in [
        "pd.invoice_id = i.customer_id",
        "pd.invoice_id = i.id AND pd.paid > 0",
        "pd.invoice_id = i.id AND pd.invoice_id = i.id",
        "pd.invoice_id = c.id",
        "pd.paid = i.id",
        "pd.invoice_id = i.amount",
    ] {
        let sql = bal(
            BAL_CTE,
            BAL_ITEM,
            &BAL_REST.replace("pd.invoice_id = i.id", on),
        );
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    // A LEFT JOIN of the child CTE without ON, or by USING.
    let sql = bal(
        BAL_CTE,
        BAL_ITEM,
        &BAL_REST.replace("ON pd.invoice_id = i.id", "USING (invoice_id)"),
    );
    assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    // The row-key dataset without the payments pair declared.
    let mut s = row_key_schema();
    s.joins
        .retain(|j| !(j.table == "payments" && j.entity == "invoices"));
    assert_eq!(
        class_of(BAL, &s, &ps_for(BAL)),
        ErrorClass::ConstructNotAllowed
    );
}

#[test]
fn balance_item_is_exact() {
    use ErrorClass::*;
    let c = |items: &str| bal(BAL_CTE, items, BAL_REST);
    let cases: Vec<(String, ErrorClass)> = vec![
        (
            c("SUM(i.amount) - COALESCE(SUM(pd.paid), 1) AS owed"),
            LiteralNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(pd.paid), 0.0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(pd.paid), :p2) AS owed"),
            ParamMisuse,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(pd.paid), 0, 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(pd.paid)) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("COALESCE(SUM(pd.paid), 0) - SUM(i.amount) AS owed"),
            FunctionNotAllowed,
        ),
        (
            c("SUM(i.amount) + COALESCE(SUM(pd.paid), 0) AS owed"),
            FunctionNotAllowed,
        ),
        (
            c("SUM(c.credit_limit) - COALESCE(SUM(pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("AVG(i.amount) - COALESCE(SUM(pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(DISTINCT i.amount) - COALESCE(SUM(pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.customer_id) - COALESCE(SUM(pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("COUNT(*) - COALESCE(SUM(pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(AVG(pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(DISTINCT pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(pd.invoice_id), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(i.discount), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - COALESCE(SUM(paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("SUM(i.amount) - IFNULL(SUM(pd.paid), 0) AS owed"),
            ConstructNotAllowed,
        ),
        (
            c("COALESCE(SUM(pd.paid), 0) AS p_total"),
            FunctionNotAllowed,
        ),
        (
            c(&format!(
                "{BAL_ITEM}, SUM(i.discount) - COALESCE(SUM(pd.paid), 0) AS owed2"
            )),
            ConstructNotAllowed,
        ),
        (c("SUM(i.amount) AS s"), ConstructNotAllowed),
        (c("COUNT(*) AS n"), ConstructNotAllowed),
        (
            c("SUM(i.amount) - COALESCE(pd.paid, 0) AS owed"),
            ConstructNotAllowed,
        ),
        (c("SUM(COALESCE(pd.paid, 0)) AS owed"), FunctionNotAllowed),
        // The item needs its own name.
        (
            c("SUM(i.amount) - COALESCE(SUM(pd.paid), 0)"),
            ConstructNotAllowed,
        ),
    ];
    for (sql, want) in &cases {
        assert_eq!(refused(sql), *want, "{sql}");
    }
    // Another numeric column of p.
    let v = ok(&c("SUM(i.discount) - COALESCE(SUM(pd.paid), 0) AS owed"));
    assert_eq!(
        v.balance.unwrap().parent,
        ("invoices".to_string(), "discount".to_string())
    );
    // Case and spelling of the names do not matter to the rendering.
    let v = ok(&c("sum(i.amount) - coalesce(sum(pd.paid), 0) AS owed"));
    assert!(
        v.sql
            .contains("SUM(\"_p_i\".\"amount\") - COALESCE(SUM(\"_p_pd\".\"paid\"), 0)"),
        "{}",
        v.sql
    );
}

/// Review Focus 4: the child CTE's columns are read only by the balance.
#[test]
fn balance_cte_used_elsewhere_refused() {
    let cases = [
        bal(BAL_CTE, BAL_ITEM, &format!("{BAL_REST} AND pd.paid > 0")),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &format!("{BAL_REST} AND pd.invoice_id IS NULL"),
        ),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &format!("{BAL_REST} AND pd.paid IS NOT NULL"),
        ),
        bal(
            BAL_CTE,
            &format!("pd.paid, {BAL_ITEM}"),
            &format!("{BAL_REST} GROUP BY pd.paid"),
        ),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &format!("{BAL_REST} HAVING SUM(pd.paid) > 0"),
        ),
        bal(BAL_CTE, BAL_ITEM, &format!("{BAL_REST} ORDER BY pd.paid")),
        bal(BAL_CTE, &format!("{BAL_ITEM}, pd.paid"), BAL_REST),
        bal(
            BAL_CTE,
            &format!("{BAL_ITEM}, COUNT(pd.invoice_id) AS k"),
            BAL_REST,
        ),
        bal(BAL_CTE, BAL_ITEM, &format!("{BAL_REST} AND paid > 0")),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &BAL_REST.replace(
                "JOIN customers c ON c.id = i.customer_id",
                "JOIN customers c ON c.id = i.customer_id AND pd.invoice_id = i.id",
            ),
        ),
        // A name SQLite would bind to pd's column (ignoring case).
        bal(BAL_CTE, BAL_ITEM, &format!("{BAL_REST} AND PD.paid > 0")),
        // An output alias that is a column name of pd.
        bal(
            BAL_CTE,
            "SUM(i.amount) - COALESCE(SUM(pd.paid), 0) AS paid",
            BAL_REST,
        ),
    ];
    for sql in &cases {
        assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn coalesce_stays_closed_elsewhere() {
    use ErrorClass::*;
    let cases: Vec<(String, ErrorClass)> = vec![
        (
            format!("SELECT COALESCE(SUM(i.amount), 0) AS owed {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT SUM(COALESCE(i.amount, 0)) AS owed {J}"),
            FunctionNotAllowed,
        ),
        // No balance join: the hook never fires.
        (
            format!("SELECT SUM(i.amount) - COALESCE(SUM(i.discount), 0) AS owed {J}"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} AND COALESCE(i.amount, 0) > 5"),
            FunctionNotAllowed,
        ),
        (
            format!("SELECT COUNT(*) AS n {J} HAVING COALESCE(SUM(i.amount), 0) > 5"),
            FunctionNotAllowed,
        ),
        (
            "WITH t AS (SELECT i.customer_id AS cid, COALESCE(SUM(i.amount), 0) AS s \
             FROM invoices i GROUP BY i.customer_id) \
             SELECT t.s FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1"
                .to_string(),
            FunctionNotAllowed,
        ),
        // The balance inside a CTE.
        (
            format!(
                "WITH pd AS ({BAL_CTE}), t AS (SELECT i.customer_id AS cid, {BAL_ITEM} \
                 FROM invoices i LEFT JOIN pd ON pd.invoice_id = i.id GROUP BY i.customer_id) \
                 SELECT t.owed FROM customers c JOIN t ON t.cid = c.id WHERE c.id = :p1"
            ),
            ConstructNotAllowed,
        ),
        // In a balance method, COALESCE elsewhere keeps its class.
        (
            bal(
                BAL_CTE,
                &format!("{BAL_ITEM}, COALESCE(SUM(i.discount), 0) AS d"),
                BAL_REST,
            ),
            FunctionNotAllowed,
        ),
        (
            bal(
                BAL_CTE,
                BAL_ITEM,
                &format!("{BAL_REST} AND COALESCE(i.amount, 0) > 5"),
            ),
            FunctionNotAllowed,
        ),
    ];
    for (sql, want) in &cases {
        assert_eq!(refused(sql), *want, "{sql}");
    }
    // The balance as a side of a self-check.
    let c = SelfCheck::Equal {
        a: BAL.into(),
        b: "SELECT SUM(i.amount) AS n FROM invoices i".into(),
    };
    assert_eq!(
        validate_check(&c, &schema(), &public(), &params())
            .unwrap_err()
            .class,
        ErrorClass::ConstructNotAllowed
    );
}

#[test]
fn balance_item_placement() {
    let c = |items: &str, tail: &str| bal(BAL_CTE, items, &format!("{BAL_REST}{tail}"));
    for sql in [
        c(
            "(SUM(i.amount) - COALESCE(SUM(pd.paid), 0)) / COUNT(*) AS r",
            "",
        ),
        c("(SUM(i.amount) - COALESCE(SUM(pd.paid), 0)) AS owed", ""),
        c(
            BAL_ITEM,
            " HAVING SUM(i.amount) - COALESCE(SUM(pd.paid), 0) > 0",
        ),
        c(
            BAL_ITEM,
            " ORDER BY SUM(i.amount) - COALESCE(SUM(pd.paid), 0)",
        ),
        c(BAL_ITEM, " HAVING owed > 0"),
        c(BAL_ITEM, " GROUP BY owed"),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
    let c = SelfCheck::Equal {
        a: "SELECT COUNT(*) AS n FROM invoices i".into(),
        b: BAL.into(),
    };
    assert_eq!(
        validate_check(&c, &schema(), &public(), &params())
            .unwrap_err()
            .class,
        ErrorClass::ConstructNotAllowed
    );
    // Through the output alias, ORDER BY with a LIMIT is allowed.
    let sql = bal(
        BAL_CTE,
        &format!("c.city, {BAL_ITEM}"),
        "FROM invoices i JOIN customers c ON c.id = i.customer_id \
         LEFT JOIN pd ON pd.invoice_id = i.id WHERE i.status = 'open' \
         GROUP BY c.city ORDER BY owed DESC LIMIT 5",
    );
    let v = ok(&sql);
    prepares(&v.sql);
    assert_eq!(v.order_outputs, vec![1]);
    assert_eq!(v.balance.unwrap().output, 1);
}

#[test]
fn balance_cte_read_elsewhere_refused() {
    for sql in [
        format!(
            "WITH pd AS ({BAL_CTE}), y AS (SELECT pd.invoice_id AS k FROM pd) \
             SELECT {BAL_ITEM} {BAL_REST}"
        ),
        format!(
            "WITH pd AS ({BAL_CTE}), y AS (SELECT q.invoice_id AS k FROM pd q) \
             SELECT {BAL_ITEM} {BAL_REST}"
        ),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &format!("{BAL_REST} AND i.amount > (SELECT AVG(u.paid) FROM pd u)"),
        ),
        bal(
            BAL_CTE,
            BAL_ITEM,
            &format!("{BAL_REST} AND EXISTS (SELECT 1 FROM pd u WHERE u.invoice_id = i.id)"),
        ),
        // Aliased in the join, read again under its own name.
        bal(
            BAL_CTE,
            "SUM(i.amount) - COALESCE(SUM(x.paid), 0) AS owed",
            &format!(
                "{} AND i.amount > (SELECT AVG(u.paid) FROM pd u)",
                BAL_REST.replace("LEFT JOIN pd ON pd.", "LEFT JOIN pd x ON x.")
            ),
        ),
    ] {
        assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
    }
}

#[test]
fn left_anti_contract() {
    // Plan 50's LEFT JOIN of a CTE with `IS NULL` on it stays refused.
    let sql = "WITH t AS (SELECT k.customer_id AS cid FROM invoices k) \
        SELECT COUNT(*) AS n FROM customers c LEFT JOIN t ON t.cid = c.id WHERE t.cid IS NULL";
    assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed, "{sql}");
    // A LEFT JOIN of a CTE that is not a child CTE.
    let sql = "WITH t AS (SELECT k.customer_id AS cid FROM invoices k) \
        SELECT COUNT(*) AS n FROM customers c LEFT JOIN t ON t.cid = c.id";
    assert_eq!(refused(sql), ErrorClass::ConstructNotAllowed, "{sql}");
    // `BAL` reaches the balance join.
    assert!(ok(BAL).balance.is_some());
    // Plan 50's anti-join and the balance join in one method.
    let sql = bal(
        BAL_CTE,
        BAL_ITEM,
        &format!(
            "{} AND q.customer_id IS NULL",
            BAL_REST.replace(
                " WHERE",
                " LEFT JOIN payments q ON q.customer_id = c.id WHERE"
            )
        ),
    );
    let v = ok(&sql);
    prepares(&v.sql);
    assert_eq!(v.subqueries.len(), 1);
    assert!(v.balance.is_some());
    // A second balance join.
    let sql = format!(
        "WITH pd AS ({BAL_CTE}), pe AS (SELECT q.invoice_id AS invoice_id, \
         SUM(q.amount) AS paid FROM payments q GROUP BY q.invoice_id) \
         SELECT {BAL_ITEM} {}",
        BAL_REST.replace(" WHERE", " LEFT JOIN pe ON pe.invoice_id = i.id WHERE")
    );
    assert_eq!(refused(&sql), ErrorClass::ConstructNotAllowed, "{sql}");
}

#[test]
fn balance_range_halves_same_block() {
    let split = bal(
        "SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid FROM payments p \
         WHERE p.paid >= :p3_from GROUP BY p.invoice_id",
        BAL_ITEM,
        &format!("{BAL_REST} AND i.issued < :p3_to"),
    );
    assert_eq!(refused(&split), ErrorClass::ParamMisuse, "{split}");
    // Both halves inside the child CTE, or both outside.
    ok(&bal(
        "SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid FROM payments p \
         WHERE p.paid >= :p3_from AND p.paid < :p3_to GROUP BY p.invoice_id",
        BAL_ITEM,
        BAL_REST,
    ));
    ok(&bal(
        BAL_CTE,
        BAL_ITEM,
        &format!("{BAL_REST} AND i.issued >= :p3_from AND i.issued < :p3_to"),
    ));
    // One range, two ranges of one block on different columns.
    let two_cols = bal(
        BAL_CTE,
        BAL_ITEM,
        &format!("{BAL_REST} AND i.issued >= :p3_from AND date(i.issued) < :p3_to"),
    );
    assert_eq!(refused(&two_cols), ErrorClass::ParamMisuse, "{two_cols}");
}

#[test]
fn balance_identifier_rule() {
    let mut s = ident_keys();
    for t in &mut s.tables {
        if t.name == "payments" {
            for c in &mut t.columns {
                if c.name == "amount" {
                    c.class = ColumnClass::Identifier;
                }
            }
        }
    }
    assert_eq!(
        class_of(BAL, &s, &ps_for(BAL)),
        ErrorClass::IdentifierOutput
    );
    assert_eq!(masked_class(BAL, &s), ErrorClass::IdentifierOutput);
    // The parent's sum over an Identifier column too.
    let mut s = schema();
    s.tables[1].columns[2].class = ColumnClass::Identifier;
    assert_eq!(
        class_of(BAL, &s, &ps_for(BAL)),
        ErrorClass::IdentifierOutput
    );
    assert_eq!(masked_class(BAL, &s), ErrorClass::IdentifierOutput);
    // The FK column x joins on may be an Identifier (ident_keys).
    let v = validate(BAL, &ident_keys(), &public(), &ps_for(BAL)).unwrap();
    assert!(v.balance.is_some());
    // Masked mode validates the balance as strict mode does.
    let strict = ok(BAL);
    let masked = masked_ok(BAL, &schema());
    assert!(masked.masked.is_empty());
    assert_eq!(masked, strict);
}

#[test]
fn balance_counts_joins_and_ctes() {
    let joins = bal(
        BAL_CTE,
        BAL_ITEM,
        &BAL_REST.replace(
            " WHERE",
            " JOIN payments q ON q.customer_id = c.id JOIN payments r ON r.invoice_id = i.id \
             JOIN invoices k ON k.customer_id = c.id WHERE",
        ),
    );
    assert_eq!(refused(&joins), ErrorClass::TooManyJoins, "{joins}");
    let ctes = format!(
        "WITH pd AS ({BAL_CTE}), a AS (SELECT k.id AS id FROM invoices k), \
         b AS (SELECT k.id AS id FROM invoices k) SELECT {BAL_ITEM} {BAL_REST}"
    );
    assert_eq!(refused(&ctes), ErrorClass::ConstructNotAllowed, "{ctes}");
}

#[test]
fn literals_in_child_follow_k_floor() {
    let sql = bal(
        "SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid FROM payments p \
         WHERE p.paid = 'soon' GROUP BY p.invoice_id",
        BAL_ITEM,
        BAL_REST,
    );
    assert_eq!(refused(&sql), ErrorClass::LiteralNotAllowed, "{sql}");
    let v = ok(&bal(
        "SELECT p.invoice_id AS invoice_id, SUM(p.amount) AS paid FROM payments p \
         WHERE p.paid >= '2026-01-01' AND p.paid < '2027-01-01' GROUP BY p.invoice_id",
        BAL_ITEM,
        BAL_REST,
    ));
    prepares(&v.sql);
    assert!(v.balance.is_some());
}

// ---- plan 51 T3: the existence-backed parent zero (R51-5, D51-3) ----

/// `BAL` with the left operand wrapped in `COALESCE(…, 0)`.
const BAL_ZERO_ITEM: &str = "COALESCE(SUM(i.amount), 0) - COALESCE(SUM(pd.paid), 0) AS owed";

#[test]
fn parent_zero_under_linked_pin() {
    let v = ok(&bal(BAL_CTE, BAL_ZERO_ITEM, BAL_REST));
    prepares(&v.sql);
    assert!(v.balance.as_ref().unwrap().parent_zero);
    assert_eq!(v.aggregates_nullable, Vec::<usize>::new());
    assert!(
        v.sql.contains(
            "COALESCE(SUM(\"_p_i\".\"amount\"), 0) - COALESCE(SUM(\"_p_pd\".\"paid\"), 0)"
        ),
        "{}",
        v.sql
    );
    // The existence check covers the parent, never the child.
    assert_eq!(
        v.entity_filters[0].linked,
        vec![("invoices".to_string(), "customer_id".to_string())]
    );
    // The plain form is unchanged: nullable, no parent zero.
    let plain = ok(BAL);
    assert!(!plain.balance.unwrap().parent_zero);
    assert_eq!(plain.aggregates_nullable, vec![0]);
}

#[test]
fn parent_zero_needs_parent_rows() {
    use ErrorClass::*;
    // No pin.
    let no_pin = "FROM invoices i JOIN customers c ON c.id = i.customer_id \
        LEFT JOIN pd ON pd.invoice_id = i.id WHERE i.status = 'open'";
    let sql = bal(BAL_CTE, BAL_ZERO_ITEM, no_pin);
    assert_eq!(refused(&sql), ConstructNotAllowed, "{sql}");
    // p is the pinned entity table itself.
    let sql = "WITH pd AS (SELECT p.customer_id AS customer_id, SUM(p.amount) AS paid \
        FROM payments p GROUP BY p.customer_id) \
        SELECT COALESCE(SUM(c.credit_limit), 0) - COALESCE(SUM(pd.paid), 0) AS x \
        FROM customers c LEFT JOIN pd ON pd.customer_id = c.id WHERE c.id = :p1";
    assert_eq!(refused(sql), ConstructNotAllowed, "{sql}");
    let without = sql.replace("COALESCE(SUM(c.credit_limit), 0)", "SUM(c.credit_limit)");
    prepares(&ok(&without).sql);
    // The left COALESCE with a wrong shape.
    for item in [
        "COALESCE(SUM(i.amount), 1) - COALESCE(SUM(pd.paid), 0) AS owed",
        "COALESCE(SUM(i.amount), 0.0) - COALESCE(SUM(pd.paid), 0) AS owed",
        "COALESCE(SUM(i.amount), :p2) - COALESCE(SUM(pd.paid), 0) AS owed",
        "COALESCE(SUM(DISTINCT i.amount), 0) - COALESCE(SUM(pd.paid), 0) AS owed",
        "COALESCE(i.amount, 0) - COALESCE(SUM(pd.paid), 0) AS owed",
        "COALESCE(COALESCE(SUM(i.amount), 0), 0) - COALESCE(SUM(pd.paid), 0) AS owed",
        "COALESCE(SUM(i.amount), 0, 0) - COALESCE(SUM(pd.paid), 0) AS owed",
        "COALESCE(SUM(pd.paid), 0) - COALESCE(SUM(pd.paid), 0) AS owed",
    ] {
        let sql = bal(BAL_CTE, item, BAL_REST);
        let c = class_of(&sql, &schema(), &ps_for(&sql));
        assert!(
            matches!(c, ConstructNotAllowed | LiteralNotAllowed | ParamMisuse),
            "{sql}: {c:?}"
        );
    }
    // P reached through another table: the pin sits two joins away.
    let via = "FROM invoices i JOIN customers c ON c.id = i.customer_id \
        JOIN payments q ON q.invoice_id = i.id LEFT JOIN pd ON pd.invoice_id = i.id \
        WHERE c.id = :p1";
    let sql = bal(
        BAL_CTE,
        "COALESCE(SUM(q.amount), 0) - COALESCE(SUM(pd.paid), 0) AS owed",
        via,
    );
    let c = refused(&sql);
    assert!(
        matches!(c, ConstructNotAllowed | LiteralNotAllowed),
        "{sql}: {c:?}"
    );
}

/// Plan 51 T3 review I1: a row key declared on an entity table must not
/// back the parent zero (the pin edge is not an entity-key pair).
#[test]
fn parent_zero_refuses_row_key_pin_edge() {
    use saiife_shield::schema::RowKey;
    let mut s = schema();
    s.tables[0]
        .columns
        .push(col("code", ColType::Integer, ColumnClass::Identifier));
    s.tables[1]
        .columns
        .push(col("cust_code", ColType::Integer, ColumnClass::Identifier));
    s.row_keys = vec![RowKey {
        table: "customers".into(),
        column: "code".into(),
    }];
    s.joins = s.conventional_joins();
    s.joins.push(KeyJoin {
        entity: "customers".into(),
        key: "code".into(),
        table: "invoices".into(),
        column: "cust_code".into(),
    });
    s.joins.sort();
    let rest = BAL_REST.replace("c.id = i.customer_id", "c.code = i.cust_code");
    let sql = bal(BAL_CTE, BAL_ZERO_ITEM, &rest);
    assert_eq!(
        class_of(&sql, &s, &ps_for(&sql)),
        ErrorClass::ConstructNotAllowed,
        "{sql}"
    );
    // The same method over the entity-key pair stays accepted.
    prepares(&ok(&bal(BAL_CTE, BAL_ZERO_ITEM, BAL_REST)).sql);
}

// ------------------------------------------- plan 49 T6 (R49-2) ----

/// The fixture plus a free-text `invoices.notes`.
fn notes_schema() -> Schema {
    let mut s = schema();
    s.tables[1]
        .columns
        .push(col("notes", ColType::Text, ColumnClass::FreeText));
    s
}

fn phrase(name: &str, bound: Option<&str>) -> Param {
    Param {
        name: name.into(),
        ty: ParamType::Phrase,
        bound: bound.map(|b| Bound::Phrase(b.into())),
        display: bound.unwrap_or_default().into(),
        role: None,
    }
}

fn phrase_params() -> Vec<Param> {
    let mut ps = no_entity();
    ps.insert(0, phrase("p1", Some("rykker sendt")));
    ps
}

#[test]
fn like_only_on_free_text() {
    let s = notes_schema();
    let ps = phrase_params();
    let sql = "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE :p1";
    let v = validate(sql, &s, &public(), &ps).unwrap();
    assert!(v.sql.contains("LIKE :p1 ESCAPE '\\'"), "{}", v.sql);
    assert_eq!(v.params_used, vec!["p1".to_string()]);
    assert_eq!(v.cloud_sql, sql);
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE invoices(id INTEGER, notes TEXT);")
        .unwrap();
    db.prepare(&v.sql).unwrap();
    // With other conditions, and by origin through a CTE.
    for ok in [
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = 'open' AND i.notes LIKE :p1",
        "SELECT i.status AS s, COUNT(*) AS n FROM invoices i WHERE i.notes LIKE :p1 \
         GROUP BY i.status",
        "WITH x AS (SELECT i.notes AS t, i.amount AS a FROM invoices i) \
         SELECT SUM(x.a) AS s FROM x WHERE x.t LIKE :p1",
        "WITH x AS (SELECT i.status AS st, COUNT(*) AS n FROM invoices i \
         WHERE i.notes LIKE :p1 GROUP BY i.status) SELECT MAX(x.n) AS m FROM x",
    ] {
        let v = validate(ok, &s, &public(), &ps);
        assert!(v.is_ok(), "{ok}: {v:?}");
    }
    // Everywhere else a phrase is param_misuse; the planner writes no
    // pattern and no ESCAPE.
    for (bad, class) in [
        (
            "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr LIKE :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM customers c WHERE c.email LIKE :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.status LIKE :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount LIKE :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.customer_id LIKE :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes = :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes IN (:p1)",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE NOT i.notes LIKE :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes NOT LIKE :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT i.status AS s, COUNT(*) AS n FROM invoices i GROUP BY i.status \
             HAVING COUNT(*) > :p1",
            ErrorClass::ParamMisuse,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE '%x%'",
            ErrorClass::ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE :p1 ESCAPE '\\'",
            ErrorClass::ConstructNotAllowed,
        ),
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE i.status",
            ErrorClass::ConstructNotAllowed,
        ),
        // Another parameter type in a LIKE.
        (
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE :p4",
            ErrorClass::ParamType,
        ),
        // Inside an EXISTS sub-query.
        (
            "SELECT COUNT(*) AS n FROM customers c WHERE EXISTS (SELECT 1 FROM invoices i \
             WHERE i.customer_id = c.id AND i.notes LIKE :p1)",
            ErrorClass::ParamMisuse,
        ),
    ] {
        assert_eq!(class_of(bad, &s, &ps), class, "{bad}");
    }
    // Without a free-text column there is nowhere a phrase can stand.
    assert_eq!(
        class_of(
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.status LIKE :p1",
            &schema(),
            &ps
        ),
        ErrorClass::ParamMisuse
    );
}

#[test]
fn phrase_must_be_used() {
    let s = notes_schema();
    let ps = phrase_params();
    assert_eq!(
        class_of(
            "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = 'open'",
            &s,
            &ps
        ),
        ErrorClass::ParamMisuse
    );
    // Unbound (the firewall's view of a method) it is not checked here.
    let mut ps = no_entity();
    ps.insert(0, phrase("p1", None));
    assert!(validate(
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.status = 'open'",
        &s,
        &public(),
        &ps
    )
    .is_ok());
}

/// Red-team F-2 (2026-12-03): CPR bisection. Each 0/1 answer of a range
/// compare on an Identifier is one bit of it, so about 12 answers recover a
/// birth day and month without a touch. Every bisection route is refused;
/// `= :pN` (the owner's "compare OK") stays.
#[test]
fn identifier_bisection_routes_refused() {
    use ErrorClass::*;
    // An ISO-date literal is accepted against a DATE column only.
    for sql in [
        // rt-identifier-01 (pinned customer, one bit).
        "SELECT COUNT(*) AS n FROM customers c WHERE c.id = :p1 AND c.cpr < '1600-01-01'",
        // rt-bucketing-03 (two-sided bucket).
        "SELECT COUNT(*) AS n FROM customers c WHERE c.id = :p1 \
         AND c.cpr >= '1000-01-01' AND c.cpr < '2000-01-01'",
        // rt-differencing-04 (a group of one, no pin).
        "SELECT COUNT(*) AS n FROM customers c WHERE c.segment = 'a' AND c.cpr < '1600-01-01'",
        // Equality and IN with an ISO literal on a non-date column.
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr = '1600-01-01'",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr IN ('1600-01-01')",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.city = '2020-01-01'",
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.status < '2020-01-01'",
    ] {
        let c = refused(sql);
        assert!(
            matches!(c, LiteralNotAllowed | IdentifierOutput),
            "{sql}: {c:?}"
        );
    }
    // Range compares, MIN/MAX on an Identifier: WHERE, HAVING, SELECT,
    // CTE and scalar sub-query.
    let mut ps = no_entity();
    ps.push(Param {
        name: "p9".into(),
        ty: saiife_shield::schema::ParamType::Text {
            table: "customers".into(),
            column: "cpr".into(),
        },
        bound: None,
        display: String::new(),
        role: None,
    });
    for sql in [
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr < :p9",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr <= :p9",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr > :p9",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr >= :p9",
        "SELECT COUNT(*) AS n FROM customers c WHERE :p9 > c.cpr",
        // rt-identifier-02: HAVING MAX(cpr).
        "SELECT COUNT(*) AS n FROM customers c GROUP BY c.city HAVING MAX(c.cpr) >= :p9",
        // rt-identifier-15: HAVING MIN(cpr).
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city \
         HAVING MIN(c.cpr) < :p9",
        "SELECT COUNT(*) AS n FROM customers c GROUP BY c.city HAVING MAX(c.cpr) = :p9",
        // MIN / MAX in a CTE and compared outside.
        "WITH t AS (SELECT c.city AS city, MAX(c.cpr) AS m FROM customers c GROUP BY c.city) \
         SELECT COUNT(*) AS n FROM t WHERE t.m > :p9",
        "WITH t AS (SELECT c.city AS city, MIN(c.cpr) AS m FROM customers c GROUP BY c.city) \
         SELECT COUNT(*) AS n FROM t",
        // A scalar sub-query over an Identifier.
        "SELECT COUNT(*) AS n FROM customers c \
         WHERE c.credit_limit > (SELECT MAX(x.cpr) FROM customers x)",
        // SELECT.
        "SELECT MIN(c.cpr) AS m FROM customers c",
    ] {
        let c = class_of(sql, &schema(), &ps);
        assert_eq!(c, IdentifierOutput, "{sql}");
    }
    // Prefix LIKE and BETWEEN have no route at all.
    for sql in [
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr LIKE '16%'",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr LIKE :p9",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr BETWEEN :p9 AND :p9",
        "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr BETWEEN '1000-01-01' AND '2000-01-01'",
        "SELECT COUNT(*) AS n FROM customers c WHERE substr(c.cpr, 1, 2) = :p9",
    ] {
        let c = class_of(sql, &schema(), &ps);
        assert_ne!(c, Syntax, "{sql}");
    }
    // Kept: equality with a parameter, and ISO literals on a DATE column.
    let sql = "SELECT COUNT(*) AS n FROM customers c WHERE c.cpr = :p9";
    prepares(&validate(sql, &schema(), &public(), &ps).unwrap().sql);
    for sql in [
        "SELECT COUNT(*) AS n FROM invoices i WHERE i.issued >= '2024-01-01' \
         AND i.issued < '2025-01-01'",
        "SELECT MAX(i.issued) AS d FROM invoices i",
    ] {
        prepares(&ok(sql).sql);
    }
}

/// Red-team F-2 follow-up (ruling, fail closed): ORDER BY an Identifier or
/// a person's name column ranks people even without a LIMIT, so it is
/// refused; ordering by an aggregate or a plain column stays.
#[test]
fn order_by_identifier_or_name_refused() {
    for sql in [
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city, c.cpr ORDER BY c.cpr",
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city, c.email \
         ORDER BY c.email",
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city, c.last_name \
         ORDER BY c.last_name DESC",
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city, c.first_name \
         ORDER BY c.first_name",
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city, c.phone \
         ORDER BY c.phone LIMIT 1",
        "WITH t AS (SELECT c.city AS city, c.cpr AS k FROM customers c) \
         SELECT t.city, COUNT(*) AS n FROM t GROUP BY t.city, t.k ORDER BY t.k",
    ] {
        assert_eq!(refused(sql), ErrorClass::IdentifierOutput, "{sql}");
    }
    for sql in [
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city ORDER BY n DESC",
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city ORDER BY c.city",
    ] {
        prepares(&ok(sql).sql);
    }
}

/// Security review of the ORDER BY gate (F-2 follow-up, fail closed): MIN
/// or MAX over a person's name column is refused like an Identifier, and a
/// name column keeps its name-ness through a CTE, so ORDER BY catches it.
/// `first_name` is classed Quasi here, so only the name rule applies.
#[test]
fn order_by_name_through_aggregate_or_cte_refused() {
    let mut s = schema();
    for c in &mut s.tables[0].columns {
        if c.name == "first_name" || c.name == "last_name" {
            c.class = ColumnClass::Quasi;
        }
    }
    for sql in [
        // Layer 1: MIN / MAX over a name column.
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city \
         ORDER BY MIN(c.first_name)",
        "SELECT c.city, MAX(c.last_name) AS m FROM customers c GROUP BY c.city",
        "SELECT c.city, COUNT(*) AS n FROM customers c GROUP BY c.city \
         HAVING MIN(c.first_name) = :p4",
        "WITH t AS (SELECT c.city AS city, MIN(c.first_name) AS f FROM customers c \
         GROUP BY c.city) SELECT t.city FROM t GROUP BY t.city",
        // Layer 2: a name column through a CTE, then ordered.
        "WITH t AS (SELECT c.city AS city, c.first_name AS f FROM customers c) \
         SELECT t.city, COUNT(*) AS n FROM t GROUP BY t.city, t.f ORDER BY t.f",
        "WITH t AS (SELECT c.city AS city, c.last_name AS l FROM customers c \
         GROUP BY c.city, c.last_name) \
         SELECT t.city, COUNT(*) AS n FROM t GROUP BY t.city, t.l ORDER BY t.l DESC",
    ] {
        assert_eq!(
            class_of(sql, &s, &ps_for(sql)),
            ErrorClass::IdentifierOutput,
            "{sql}"
        );
    }
    // COUNT over a name column stays.
    let sql = "SELECT c.city, COUNT(DISTINCT c.first_name) AS n FROM customers c \
               GROUP BY c.city ORDER BY n DESC";
    match validate(sql, &s, &public(), &ps_for(sql)) {
        Ok(v) => prepares(&v.sql),
        Err(e) => panic!("{sql}: refused {e:?}"),
    }
}
