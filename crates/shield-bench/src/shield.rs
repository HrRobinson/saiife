//! Builds the Data Shield dataset from the generated SQLite file with the
//! real plan 43 pipeline: stage the snapshot, take the classifier's
//! proposals as a user who accepts every suggestion would (a refused
//! `public` becomes `sensitive`), declare the two entities and the invoices
//! row key with its two joins (plan 51), finish (lexicon, public values,
//! keyed index, allow list) with a fixed test key.

use crate::report::BuildPhase;
use crate::rss;
use saiife_shield::dataset::{
    finish, load_manifest, propose, stage_snapshot, BuildProgress, DatasetDir, Manifest, Phase,
    DEFAULT_K,
};
use saiife_shield::index::{read_allow, AllowList, IndexKey, KnownIndex, ALLOW_FILE};
use saiife_shield::lexicon::Lexicon;
use saiife_shield::schema::{
    ColumnClass, ColumnInfo, EntitySpec, KeyJoin, RowKey, Schema, TableInfo,
};
use saiife_shield::source::SqliteSource;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;
use zeroize::Zeroizing;

/// The fixed bench key: never use it for real data.
pub fn test_key() -> IndexKey {
    let s = concat!("shield-bench-", "synthetic-only-", "fixed-test-key");
    let mut k = [0u8; 32];
    for (d, b) in k.iter_mut().zip(s.bytes().cycle()) {
        *d = b;
    }
    IndexKey(Zeroizing::new(k))
}

pub struct Built {
    pub manifest: Manifest,
    /// Wall time and peak RSS per build phase (snapshot, propose, lexicon,
    /// index, ...).
    pub phases: Vec<BuildPhase>,
    /// (table.column, class, reason) as accepted.
    pub classes: Vec<(String, String, String)>,
    pub bytes: u64,
}

fn dir_bytes(p: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_bytes(&e.path()),
            _ => e.metadata().map(|m| m.len()).unwrap_or(0),
        })
        .sum()
}

/// `root`'s last component is the dataset name.
pub fn build(source: &Path, root: &Path) -> Result<Built, String> {
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let dir = DatasetDir {
        root: root.to_path_buf(),
    };
    let mut phases: Vec<BuildPhase> = Vec::new();
    let mut src = SqliteSource::open(source).map_err(|e| format!("open source: {e}"))?;
    // A phase's peak is only known when the reset before it worked: a
    // failed reset gives `None` (the gate fails closed on it), never the
    // process's lifetime peak.
    let peak = |reset: bool| if reset { rss::peak_mib().ok() } else { None };
    let t = Instant::now();
    let reset = rss::reset_peak().is_ok();
    let info = stage_snapshot(&dir, &mut src, &mut |_p: BuildProgress| {})
        .map_err(|e| format!("snapshot: {e}"))?;
    phases.push(BuildPhase::new("snapshot", t.elapsed(), peak(reset)));
    drop(src);
    let t = Instant::now();
    let reset = rss::reset_peak().is_ok();
    let props = propose(&info.path, DEFAULT_K).map_err(|e| format!("propose: {e}"))?;
    phases.push(BuildPhase::new("propose", t.elapsed(), peak(reset)));

    let mut tables: Vec<TableInfo> = Vec::new();
    let mut classes = Vec::new();
    for p in &props {
        let class = match (p.guess.class, p.public_refusal) {
            (ColumnClass::Public, Some(_)) => ColumnClass::Sensitive,
            (c, _) => c,
        };
        classes.push((
            format!("{}.{}", p.table, p.column),
            format!("{class:?}").to_lowercase(),
            p.guess.reason.to_string(),
        ));
        let col = ColumnInfo {
            name: p.column.clone(),
            ty: p.ty,
            class,
            alias: None,
        };
        match tables.iter_mut().find(|t| t.name == p.table) {
            Some(t) => t.columns.push(col),
            None => tables.push(TableInfo {
                name: p.table.clone(),
                alias: None,
                rows: 0,
                columns: vec![col],
            }),
        }
    }
    let entities = entities();
    let schema = Schema {
        dataset: name.parse().map_err(|_| "a bad dataset name".to_string())?,
        tables,
        entities,
        joins: invoice_joins(),
        row_keys: vec![RowKey {
            table: "invoices".into(),
            column: "id".into(),
        }],
    };
    let mut timeline: Vec<BuildPhase> = Vec::new();
    let mut cur: Option<(Phase, Instant)> = None;
    let phase_name = |p: Phase| format!("{p:?}").to_lowercase();
    let t0 = Instant::now();
    let mut reset = rss::reset_peak().is_ok();
    let m = finish(
        &dir,
        &schema,
        DEFAULT_K,
        &test_key(),
        &mut |_| Ok(()),
        &mut |p: BuildProgress| {
            if cur.map(|c| c.0) != Some(p.phase) {
                let now = Instant::now();
                if let Some((lp, t)) = cur {
                    timeline.push(BuildPhase::new(&phase_name(lp), now - t, peak(reset)));
                    reset = rss::reset_peak().is_ok();
                }
                cur = Some((p.phase, now));
            }
        },
    )
    .map_err(|e| format!("finish: {e}"))?;
    if let Some((lp, t)) = cur {
        timeline.push(BuildPhase::new(&phase_name(lp), t.elapsed(), peak(reset)));
    }
    if timeline.is_empty() {
        timeline.push(BuildPhase::new("finish", t0.elapsed(), peak(reset)));
    }
    phases.extend(timeline);
    Ok(Built {
        manifest: m,
        phases,
        classes,
        bytes: dir_bytes(root),
    })
}

/// Plan 51 (R51-1): `invoices.id` is a declared row key (invoices is no
/// entity), and payments and invoice lines join it by hand (row keys have
/// no naming convention). `finish` adds the conventional customer and
/// product joins.
pub fn invoice_joins() -> Vec<KeyJoin> {
    ["payments", "invoice_lines"]
        .into_iter()
        .map(|t| KeyJoin {
            entity: "invoices".into(),
            key: "id".into(),
            table: t.into(),
            column: "invoice_id".into(),
        })
        .collect()
}

/// The bench's two entities: customers (first and last name, shown with the
/// city) and products (name, shown with the category).
pub fn entities() -> Vec<EntitySpec> {
    vec![
        EntitySpec {
            table: "customers".into(),
            key: "id".into(),
            names: vec!["first_name".into(), "last_name".into()],
            show: vec!["city".into()],
            word: "customer".into(),
            word_da: "kunde".into(),
        },
        EntitySpec {
            table: "products".into(),
            key: "id".into(),
            names: vec!["name".into()],
            show: vec!["category".into()],
            word: "product".into(),
            word_da: "produkt".into(),
        },
    ]
}

/// The opened pieces the questions run against.
pub struct Opened {
    pub manifest: Manifest,
    pub index: KnownIndex,
    pub allow: AllowList,
    pub lex: Lexicon,
    pub snapshot: std::path::PathBuf,
}

pub fn open(root: &Path) -> Result<Opened, String> {
    let dir = DatasetDir {
        root: root.to_path_buf(),
    };
    let manifest = load_manifest(&dir).map_err(|e| format!("manifest: {e}"))?;
    let index = KnownIndex::open(&dir.live(), test_key()).map_err(|e| format!("index: {e}"))?;
    let allow = read_allow(&dir.live().join(ALLOW_FILE)).map_err(|e| format!("allow list: {e}"))?;
    let lex = Lexicon::open(&dir.lexicon()).map_err(|e| format!("lexicon: {e}"))?;
    Ok(Opened {
        manifest,
        index,
        allow,
        lex,
        snapshot: dir.snapshot(),
    })
}

/// `table.column` -> public k-floor values, for the report.
pub fn public_summary(m: &Manifest) -> BTreeMap<String, usize> {
    m.public
        .iter()
        .map(|p| (p.column.clone(), p.passing.len()))
        .collect()
}
