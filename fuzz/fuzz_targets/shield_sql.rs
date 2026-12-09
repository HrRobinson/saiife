#![no_main]
use libfuzzer_sys::fuzz_target;
use saiife_shield::plan::{parse_reply, METHOD_MAX};
use saiife_shield::public::PublicValues;
use saiife_shield::schema::{
    Bound, ColType, ColumnClass, ColumnInfo, EntitySpec, Param, ParamType, Schema, TableInfo,
};
use saiife_shield::sql::{validate, validate_check, Validated, MAX_COLUMNS};

// Byte 0 picks the draft's parameters (`params`); the rest (UTF-8) is both a
// planner method (`sql::validate`) and a planner reply (`plan::parse_reply`;
// when it parses, its method and checks are validated too). Shield is used
// through its public API only.

// ---- copied from crates/shield/tests/common/mod.rs ----

fn col(name: &str, ty: ColType, class: ColumnClass) -> ColumnInfo {
    ColumnInfo {
        name: name.into(),
        ty,
        class,
        alias: None,
    }
}

/// customers(id, first_name, last_name, city, credit_limit, segment),
/// invoices(id, customer_id, amount, status, issued, discount),
/// payments(id, customer_id, invoice_id, amount, paid); entities customers
/// and invoices.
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
                    col("id", Integer, Identifier),
                    col("first_name", Text, Identifier),
                    col("last_name", Text, Identifier),
                    col("city", Text, Quasi),
                    col("credit_limit", Real, Sensitive),
                    col("segment", Text, Public),
                ],
            },
            TableInfo {
                name: "invoices".into(),
                alias: None,
                rows: 5000,
                columns: vec![
                    col("id", Integer, Identifier),
                    col("customer_id", Integer, Identifier),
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
                    col("id", Integer, Identifier),
                    col("customer_id", Integer, Identifier),
                    col("invoice_id", Integer, Identifier),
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

fn public() -> Vec<PublicValues> {
    vec![PublicValues {
        column: "invoices.status".into(),
        passing: vec!["open".into(), "paid".into()],
        total_distinct: 3,
    }]
}

fn entity_named(name: &str, key: i64) -> Param {
    Param {
        name: name.into(),
        ty: ParamType::Entity {
            table: "customers".into(),
            word: "customer".into(),
        },
        bound: Some(Bound::Keys(vec![key])),
        display: format!("Customer #{key}"),
        role: None,
    }
}

// ---- end of copy ----

fn params(sel: u8) -> Vec<Param> {
    match sel % 3 {
        0 => vec![],
        1 => vec![entity_named("p1", 1)],
        _ => vec![
            entity_named("p1", 1),
            Param {
                name: "p2".into(),
                ty: ParamType::DateRange,
                bound: Some(Bound::DateRange("2026-02-01".into(), "2026-03-06".into())),
                display: "Feb 2026".into(),
                role: None,
            },
            Param {
                name: "p3".into(),
                ty: ParamType::Integer,
                bound: Some(Bound::Integer(100)),
                display: "100".into(),
                role: None,
            },
        ],
    }
}

/// What `validate` guarantees of an accepted method.
fn check(sql: &str, v: &Validated, params: &[Param]) {
    // `sql` is rendered from `ast`, and `cloud_sql` is the input as written.
    assert_eq!(v.sql, v.ast.to_string());
    assert_eq!(v.cloud_sql, sql);
    // At most MAX_COLUMNS outputs, every outermost one named, the names
    // unique ignoring ASCII case.
    let cols = v.output_columns();
    assert!(cols.len() <= MAX_COLUMNS);
    for (i, a) in cols.iter().enumerate() {
        assert!(
            !cols[..i].iter().any(|b| b.eq_ignore_ascii_case(a)),
            "duplicate output column"
        );
    }
    // One filter per entity parameter, same order.
    assert_eq!(v.entity_filters.len(), v.entity_params.len());
    for (f, p) in v.entity_filters.iter().zip(&v.entity_params) {
        assert_eq!(&f.param, p);
    }
    // Every bound entity parameter is used.
    for p in params {
        if matches!(p.ty, ParamType::Entity { .. }) && p.bound.is_some() {
            assert!(v.entity_params.contains(&p.name));
        }
    }
}

fn run(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let schema = schema();
    let public = public();
    let params = params(sel);

    let res = validate(text, &schema, &public, &params);
    if text.len() > METHOD_MAX {
        assert!(res.is_err());
    }
    if let Ok(v) = res {
        check(text, &v, &params);
    }
    // No public values at all: nothing passes as a literal.
    if let Ok(v) = validate(text, &schema, &[], &params) {
        check(text, &v, &params);
    }

    if let Ok(reply) = parse_reply(text) {
        assert!(reply.method.len() <= METHOD_MAX);
        if let Ok(v) = validate(&reply.method, &schema, &public, &params) {
            check(&reply.method, &v, &params);
        }
        for c in &reply.checks {
            let _ = validate_check(c, &schema, &public, &params);
        }
    }
}

fuzz_target!(|data: &[u8]| run(data));
