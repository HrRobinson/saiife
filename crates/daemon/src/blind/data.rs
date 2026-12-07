//! Dataset import, commit, refresh and removal (plan 47 Task 2; R47-3 to
//! R47-6, rulings P47-5, P47-6, P47-17). The daemon does the I/O; the
//! shield builds (`stage_snapshot`, `propose`, `finish`, `load_manifest`).
//!
//! - `blind.data.stage` reads the source into `stage/` and answers the
//!   classifier's proposals. Nothing is live and nothing is recorded.
//! - `blind.data.commit` builds the staged snapshot with the policy's
//!   classes, makes it live and writes `classes.json` (the baseline).
//! - `blind.data.refresh` re-reads the source and builds, in the background.
//! - `blind.data.rm` removes the dataset's directory; one with keys only
//!   through the `blind:keys` touch (`blind.touch.begin {purpose:
//!   data_rm}`), which also shreds the keys (spec §6.3).
//! - `blind.data.revoke` withdraws an unspent `blind:loosen` grant (its
//!   author or an admin; recorded first, `blind_loosen_revoke`).
//!
//! One build at a time per dataset: the state is `Building` while one runs
//! (an ask gets the refreshing answer; an ask already running keeps its
//! open files). Files holding data are 0600 in 0700 dirs. No answer, record
//! or error text carries a cell value.

use super::audit::{self, BlindRecord};
use super::calc::{HeldSnapshot, HELD_DIR};
use super::ops::{effective_approvers, role, role_listed, Roles};
use super::pg::{self, PgSource};
pub use super::OPENING;
use super::{keys, private_dir, write_private, Blind, DatasetState, LiveHandles, Refusal};
use crate::ops::{Conn, Ctx};
use saiife_ipc::msg::ErrorCode;
use saiife_ipc::peer::PeerCred;
use saiife_policy::blind::{BlindDataset, BlindSource, CalcMode};
use saiife_shield::dataset::{
    finish, load_manifest, propose, stage_snapshot, DatasetDir, Manifest, Proposal,
    MANIFEST_VERSION,
};
use saiife_shield::index::{read_allow, KnownIndex, ALLOW_FILE};
use saiife_shield::lang::NumberLocale;
use saiife_shield::lexicon::Lexicon;
use saiife_shield::methods::MethodStore;
use saiife_shield::ner::{DetectError, NameDetector, SpanLabel};
use saiife_shield::public::{PublicValues, NO_IDENTIFIER};
use saiife_shield::schema::{
    rows_band, ColType, ColumnClass, ColumnInfo, DatasetName, EntitySpec, KeyJoin, RowKey, Schema,
    TableInfo,
};
use saiife_shield::source::{CsvSource, RowSource, SqliteSource, XlsxSource, MAX_FILE_BYTES};
use saiife_shield::standin::KeySet;
use saiife_shield::ShieldError;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// The classes in force, written by every build that went live (R47-6).
pub const CLASSES_FILE: &str = "classes.json";
/// The unspent loosen grants (written by plan 48 after a `blind:loosen` touch).
pub const LOOSEN_FILE: &str = "loosen.json";
/// What `stage` saw (names and types only), for `commit`.
const STAGED_FILE: &str = "staged.json";
/// The users and approvers the dataset was last built with (S3).
pub(crate) const ACCESS_FILE: &str = "access.json";
/// The dataset's approved methods (plan 45).
pub(crate) const METHODS_FILE: &str = "methods.json";
/// Where a SQLite source is copied while it is read (`stage/` is emptied by
/// the snapshot, so the copy cannot live there).
const IMPORT_DIR: &str = "import";
const IMPORT_FILE: &str = "source.sqlite";
/// An entity's words when the policy gives none.
const DEFAULT_WORD: &str = "record";
const DEFAULT_WORD_DA: &str = "post";
/// Larger than any classes or grants file.
const MAX_SMALL_JSON: u64 = 16 << 20;

/// `table.column` -> its class.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Classes(pub BTreeMap<String, ColumnClass>);

/// A `blind:loosen` touch's grant: `column` may become `class`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoosenGrant {
    /// `table.column`.
    pub column: String,
    pub class: ColumnClass,
    pub touched_at: String,
    pub by: String,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LoosenFile {
    grants: Vec<LoosenGrant>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Staged {
    /// [`source_id`] of what was read.
    source: String,
    snapshot_sha256: String,
    tables: Vec<StagedTable>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedTable {
    name: String,
    columns: Vec<(String, ColType)>,
}

/// A snapshot's tables and their typed columns.
type Layout = Vec<(String, Vec<(String, ColType)>)>;

fn bad(text: impl Into<String>) -> Refusal {
    Refusal::new(ErrorCode::BadRequest, text)
}

fn unavailable(text: impl Into<String>) -> Refusal {
    Refusal::new(ErrorCode::Unavailable, text)
}

fn not_in_policy(d: &DatasetName) -> Refusal {
    bad(format!(
        "{d} is not in policy: write policy.d/blind-{d}.toml and reload"
    ))
}

pub(crate) fn class_name(c: ColumnClass) -> &'static str {
    match c {
        ColumnClass::Identifier => "identifier",
        ColumnClass::Quasi => "quasi",
        ColumnClass::Sensitive => "sensitive",
        ColumnClass::FreeText => "free_text",
        ColumnClass::Public => "public",
    }
}

/// The policy's class text; one the policy load did not accept cannot
/// reach here, and anything else is the strictest class.
fn parse_class(s: &str) -> ColumnClass {
    serde_json::from_value(Value::String(s.to_string())).unwrap_or(ColumnClass::Sensitive)
}

/// The schema a build uses (R47-6): each column's policy class (none:
/// `sensitive`), unless that is looser than the baseline's and no grant
/// names the new class; then the baseline's class stays, with a warning.
/// Also the indexes of the grants that were applied.
fn schema_for(
    cfg: &BlindDataset,
    name: &DatasetName,
    layout: &Layout,
    baseline: &Classes,
    grants: &[LoosenGrant],
) -> (Schema, Vec<String>, Vec<usize>) {
    let mut warnings = Vec::new();
    let mut applied = Vec::new();
    let mut tables = Vec::new();
    for (t, cols) in layout {
        let mut columns = Vec::new();
        for (c, ty) in cols {
            let key = format!("{t}.{c}");
            let ccfg = cfg.columns.get(&key);
            let want = ccfg.map_or(ColumnClass::Sensitive, |x| parse_class(&x.class));
            let class = match baseline.0.get(&key) {
                Some(&old) if want.is_looser_than(old) => {
                    match grants
                        .iter()
                        .position(|g| g.column == key && g.class == want)
                    {
                        Some(i) => {
                            applied.push(i);
                            want
                        }
                        None => {
                            warnings.push(format!(
                                "{key} was made {} in policy without a blind:loosen touch; still {}",
                                class_name(want),
                                class_name(old)
                            ));
                            old
                        }
                    }
                }
                _ => want,
            };
            columns.push(ColumnInfo {
                name: c.clone(),
                ty: *ty,
                class,
                alias: ccfg.and_then(|x| x.alias.clone()),
            });
        }
        tables.push(TableInfo {
            name: t.clone(),
            alias: cfg.tables.get(t).and_then(|x| x.alias.clone()),
            rows: 0,
            columns,
        });
    }
    let entities = cfg
        .entity
        .iter()
        .map(|e| EntitySpec {
            table: e.table.clone(),
            key: e.key.clone(),
            names: e.names.clone(),
            show: e.show.clone(),
            word: e.word.clone().unwrap_or_else(|| DEFAULT_WORD.into()),
            word_da: e.word_da.clone().unwrap_or_else(|| DEFAULT_WORD_DA.into()),
        })
        .collect();
    let mut joins: Vec<KeyJoin> = cfg
        .joins
        .iter()
        .map(|j| KeyJoin {
            entity: j.entity.clone(),
            key: j.key.clone(),
            table: j.table.clone(),
            column: j.column.clone(),
        })
        .collect();
    joins.sort();
    joins.dedup();
    let mut row_keys: Vec<RowKey> = cfg
        .keys
        .iter()
        .map(|k| RowKey {
            table: k.table.clone(),
            column: k.column.clone(),
        })
        .collect();
    row_keys.sort();
    row_keys.dedup();
    let schema = Schema {
        dataset: name.clone(),
        tables,
        entities,
        joins,
        row_keys,
    };
    (schema, warnings, applied)
}

/// The effective schema of a built dataset under `cfg` (R47-6), and the
/// warnings `status` shows.
pub fn effective_schema(
    cfg: &BlindDataset,
    m: &Manifest,
    baseline: &Classes,
    grants: &[LoosenGrant],
) -> (Schema, Vec<String>) {
    let (s, w, _) = schema_for(cfg, &m.dataset, &layout_of(&m.schema), baseline, grants);
    (s, w)
}

fn layout_of(s: &Schema) -> Layout {
    s.tables
        .iter()
        .map(|t| {
            (
                t.name.clone(),
                t.columns.iter().map(|c| (c.name.clone(), c.ty)).collect(),
            )
        })
        .collect()
}

/// The loosen warnings of a live dataset under the policy in force.
pub fn warnings(ctx: &Ctx, name: &DatasetName) -> Vec<String> {
    let (Some((cfg, _)), DatasetState::Live { manifest, .. }) =
        (policy_dataset(ctx, name), ctx.blind.state(name))
    else {
        return Vec::new();
    };
    let dir = ctx.blind.dataset_dir(name);
    // P47-22: no readable baseline is the live build's classes.
    let base = read_small::<Classes>(&dir.root.join(CLASSES_FILE))
        .ok()
        .flatten()
        .unwrap_or_else(|| classes_of(&manifest.schema));
    let grants = read_grants(&dir).unwrap_or_default();
    effective_schema(&cfg, &manifest, &base, &grants).1
}

/// The class `column` (`table.column`) of the live build `m` is held at
/// (plan 48 T3, R48-8: the `from` of a loosening): the class baseline
/// (`classes.json`), else the live build's own class (ruling P47-22).
/// None: no such column.
pub(crate) fn class_in_force(
    ctx: &Ctx,
    name: &DatasetName,
    m: &Manifest,
    column: &str,
) -> Option<ColumnClass> {
    let live = classes_of(&m.schema);
    let have = live.0.get(column).copied()?;
    let dir = ctx.blind.dataset_dir(name);
    let base = read_small::<Classes>(&dir.root.join(CLASSES_FILE))
        .ok()
        .flatten();
    Some(base.and_then(|b| b.0.get(column).copied()).unwrap_or(have))
}

/// Adds the `blind:loosen` grant `g` to `loosen.json` (plan 48 T3,
/// R48-8): it replaces an unspent grant for the same column. Held as a
/// build (one at a time per dataset, P47-5), so a refresh that spends
/// grants never loses this one; busy while a refresh runs.
pub(crate) fn add_grant(ctx: &Ctx, name: &DatasetName, g: LoosenGrant) -> Result<(), Refusal> {
    let guard = BuildGuard::begin(&ctx.blind, name)?;
    let dir = ctx.blind.dataset_dir(name);
    let mut grants = read_grants(&dir)?;
    grants.retain(|o| o.column != g.column);
    grants.push(g);
    let f = LoosenFile { grants };
    let r = write_private(&dir.root.join(LOOSEN_FILE), &json_bytes(&f))
        .map_err(|e| unavailable(format!("could not write {LOOSEN_FILE}: {e}")));
    drop(guard);
    r
}

/// `blind.data.revoke {dataset, column, class}` (plan 48 final review m6):
/// withdraws the unspent `blind:loosen` grant that `column` may become
/// `class`, when the policy write or reload after its touch failed, so a
/// later hand edit to the same class cannot spend it without a fresh
/// touch. It only tightens, so it takes no touch; the role is `data`'s,
/// and the grant must be the peer's own unless the peer is an admin (M-b:
/// one approver cannot withdraw another's pending touch). The record
/// first (`blind_loosen_revoke`): a withdrawal that cannot be recorded
/// does not happen (M-a). `{revoked: bool}`: whether such a grant was
/// there.
pub async fn revoke(
    ctx: &Arc<Ctx>,
    peer: &PeerCred,
    args: &Map<String, Value>,
) -> Result<Value, Refusal> {
    let name = dataset_arg(args)?;
    let str_of = |k: &str| {
        args.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| bad(format!("{k} is required")))
    };
    let column = str_of("column")?.to_string();
    let class: ColumnClass = serde_json::from_value(Value::String(str_of("class")?.into()))
        .map_err(|_| bad("class is not a column class"))?;
    let cfg = policy_dataset(ctx, &name).map(|p| p.0);
    let roles = data_roles(ctx, peer, &name, cfg.as_ref()).await;
    if !roles.may_manage() {
        return Err(manage_refusal(&name));
    }
    let me = ctx
        .name_of(peer.uid)
        .await
        .unwrap_or_else(|| peer.uid.to_string());
    let guard = BuildGuard::begin(&ctx.blind, &name)?;
    let dir = ctx.blind.dataset_dir(&name);
    let mut grants = read_grants(&dir)?;
    let Some(at) = grants
        .iter()
        .position(|g| g.column == column && g.class == class)
    else {
        drop(guard);
        let mut a = Map::new();
        a.insert("revoked".into(), Value::Bool(false));
        return Ok(Value::Object(a));
    };
    if !roles.admin && grants[at].by != me {
        return Err(Refusal::new(
            ErrorCode::Forbidden,
            format!(
                "only the approver who loosened {column} ({}) or an admin may revoke the grant",
                grants[at].by
            ),
        ));
    }
    let live = guard.previous_live().map(|p| p.1);
    audit::write(
        ctx,
        peer.uid,
        name.as_str(),
        BlindRecord::LoosenRevoke {
            dataset: name.to_string(),
            column: column.clone(),
            class,
        },
        live.as_ref().and_then(|h| h.index.as_ref()),
    )
    .await
    .map_err(|e| {
        unavailable(format!(
            "the grant was not revoked: the revoke could not be recorded: {e}"
        ))
    })?;
    drop(live);
    grants.remove(at);
    let path = dir.root.join(LOOSEN_FILE);
    tokio::task::spawn_blocking(move || write_private(&path, &json_bytes(&LoosenFile { grants })))
        .await
        .map_err(join_err)?
        .map_err(|e| unavailable(format!("could not write {LOOSEN_FILE}: {e}")))?;
    drop(guard);
    let mut a = Map::new();
    a.insert("revoked".into(), Value::Bool(true));
    Ok(Value::Object(a))
}

/// Plan 49 R49-5: the dataset's `number_locale` in the policy in force
/// (`"da"`/`"en"`, validated at load); absent or unknown is `None` (the
/// user is asked). The user's remembered locale comes first (plan 49 T9).
pub(crate) fn number_locale(ctx: &Ctx, name: &DatasetName) -> Option<NumberLocale> {
    let (cfg, _) = policy_dataset(ctx, name)?;
    NumberLocale::parse(cfg.number_locale.as_deref()?)
}

/// The dataset in the policy in force, and its `k`.
fn policy_dataset(ctx: &Ctx, name: &DatasetName) -> Option<(BlindDataset, u32)> {
    let p = ctx.policy();
    let s = p.system?;
    let d = s.blind.dataset.iter().find(|d| d.name == name.as_str())?;
    Some((d.clone(), s.blind.k_for(d)))
}

// ------------------------------------------------------------ files ----

/// A small JSON file of ours: missing is `None`; never through a link.
pub(crate) fn read_small<T: serde::de::DeserializeOwned>(p: &Path) -> io::Result<Option<T>> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(p);
    let f = match f {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut b = Vec::new();
    f.take(MAX_SMALL_JSON + 1).read_to_end(&mut b)?;
    if b.len() as u64 > MAX_SMALL_JSON {
        return Err(io::Error::other("too large"));
    }
    serde_json::from_slice(&b)
        .map(Some)
        .map_err(|_| io::Error::other("not valid"))
}

fn read_grants(dir: &DatasetDir) -> Result<Vec<LoosenGrant>, Refusal> {
    read_small::<LoosenFile>(&dir.root.join(LOOSEN_FILE))
        .map(|f| f.unwrap_or_default().grants)
        .map_err(|e| unavailable(format!("{LOOSEN_FILE} cannot be read: {e}")))
}

fn json_bytes<T: serde::Serialize>(v: &T) -> Vec<u8> {
    // Plain maps and lists of strings: serialising cannot fail.
    serde_json::to_vec_pretty(v).unwrap_or_default()
}

/// Removes `p` (a file, a link or a whole dir), never following a link.
fn remove_entry(p: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(md) if md.is_dir() => std::fs::remove_dir_all(p),
        Ok(_) => std::fs::remove_file(p),
    }
}

// ----------------------------------------------------------- source ----

/// A file source's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Csv,
    Xlsx,
    Sqlite,
}

/// What a build reads from.
enum Input {
    File {
        kind: FileKind,
        file: File,
        name: String,
    },
    Pg(PgSource),
}

fn kind_of(src: &BlindSource) -> &'static str {
    match src {
        BlindSource::Csv { .. } => "csv",
        BlindSource::Xlsx { .. } => "xlsx",
        BlindSource::Sqlite { .. } => "sqlite",
        BlindSource::Postgres { .. } => "postgres",
    }
}

fn file_kind(kind: &str) -> Option<FileKind> {
    match kind {
        "csv" => Some(FileKind::Csv),
        "xlsx" => Some(FileKind::Xlsx),
        "sqlite" => Some(FileKind::Sqlite),
        _ => None,
    }
}

/// The one descriptor a file source is passed as (R47-5).
fn one_file(fds: Vec<std::os::fd::OwnedFd>, kind: &str) -> Result<File, Refusal> {
    let mut fds = fds;
    if fds.len() != 1 {
        return Err(bad(format!(
            "a {kind} source is passed as one open file (the CLI opens it)"
        )));
    }
    let f = File::from(fds.remove(0));
    match f.metadata() {
        Ok(md) if md.is_file() => Ok(f),
        _ => Err(bad("the passed descriptor is not a regular file")),
    }
}

/// Removes the SQLite copy when the read is over.
struct ImportCopy(PathBuf);

impl Drop for ImportCopy {
    fn drop(&mut self) {
        let _ = remove_entry(&self.0);
    }
}

/// `file` copied into `<dataset>/import/source.sqlite` (0600 in 0700): a
/// SQLite source needs a path.
fn copy_import(dir: &DatasetDir, mut file: File) -> io::Result<(ImportCopy, PathBuf)> {
    let d = dir.root.join(IMPORT_DIR);
    remove_entry(&d)?;
    private_dir(&d)?;
    let guard = ImportCopy(d.clone());
    let p = d.join(IMPORT_FILE);
    let mut out = crate::fsx::new_private_file(&p)?;
    let n = io::copy(&mut (&mut file).take(MAX_FILE_BYTES + 1), &mut out)?;
    if n > MAX_FILE_BYTES {
        return Err(io::Error::other("the file is over the size limit"));
    }
    out.sync_all()?;
    Ok((guard, p))
}

/// The file of one staged source: its base name and the `sha256:<hex>` of
/// its raw bytes as received (B1; read by the pseudo feature).
const SOURCE_FILE: &str = "source.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct SourceFingerprint {
    name: String,
    sha256: String,
}

/// The `sha256:<hex>` of a file source's bytes, read before any
/// conversion; the file is rewound. None: not seekable or unreadable.
fn fingerprint_of(file: &mut File) -> Option<String> {
    file.rewind().ok()?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_FILE_BYTES {
            file.rewind().ok()?;
            return None;
        }
        ctx.update(&buf[..n]);
    }
    file.rewind().ok()?;
    Some(format!(
        "sha256:{}",
        crate::api_ops::hex(ctx.finish().as_ref())
    ))
}

/// The base name and `sha256:<hex>` of the file source each staged build of
/// `name` came from. Empty: none recorded (a Postgres source, or nothing
/// staged) or unreadable.
pub fn source_fingerprints(ctx: &Ctx, name: &DatasetName) -> Vec<(String, String)> {
    let dir = ctx.blind.dataset_dir(name);
    match read_small::<SourceFingerprint>(&dir.root.join(SOURCE_FILE)) {
        Ok(Some(f)) => vec![(f.name, f.sha256)],
        _ => Vec::new(),
    }
}

/// The source as rows (on the blocking build thread), and the SQLite copy
/// to remove after the snapshot.
fn open_input(
    dir: &DatasetDir,
    input: Input,
) -> Result<(Box<dyn RowSource + Send>, Option<ImportCopy>), Refusal> {
    let shield = |e: ShieldError| shield_refusal(&e);
    Ok(match input {
        Input::Pg(p) => (Box::new(p), None),
        Input::File { kind, file, name } => match kind {
            FileKind::Csv => (
                Box::new(CsvSource::open(Box::new(file), &name).map_err(shield)?),
                None,
            ),
            FileKind::Xlsx => (
                Box::new(XlsxSource::open(file, &name).map_err(shield)?),
                None,
            ),
            FileKind::Sqlite => {
                private_dir(&dir.root).map_err(|e| unavailable(format!("the dataset dir: {e}")))?;
                let (guard, p) = copy_import(dir, file)
                    .map_err(|e| unavailable(format!("could not copy {name}: {e}")))?;
                (
                    Box::new(SqliteSource::open(&p).map_err(shield)?),
                    Some(guard),
                )
            }
        },
    })
}

/// A shield error as an answer. Shield texts name files, tables, columns
/// and rows only, never a value.
fn shield_refusal(e: &ShieldError) -> Refusal {
    match e {
        ShieldError::Source {
            file,
            table: Some(t),
            why,
            ..
        } if file == "policy" && *why == NO_IDENTIFIER => bad(format!("table {t} {NO_IDENTIFIER}")),
        ShieldError::Io(_) | ShieldError::Sqlite(_) => unavailable(e.to_string()),
        _ => bad(e.to_string()),
    }
}

// ------------------------------------------------------------ build ----

/// Holds a dataset in `Building`. Dropped without [`BuildGuard::done`], it
/// puts back the state it replaced (a build that failed before its swap
/// leaves the old one live). Both go through [`Blind::end_build`], so keys
/// shredded meanwhile never end `Live`.
struct BuildGuard {
    blind: Arc<Blind>,
    name: DatasetName,
    previous: Option<DatasetState>,
}

impl BuildGuard {
    fn begin(blind: &Arc<Blind>, name: &DatasetName) -> Result<BuildGuard, Refusal> {
        let previous = blind.begin_build(name)?;
        Ok(BuildGuard {
            blind: Arc::clone(blind),
            name: name.clone(),
            previous: Some(previous),
        })
    }

    fn had_live(&self) -> bool {
        matches!(self.previous, Some(DatasetState::Live { .. }))
    }

    /// The build that was live: its handles (the record scrub) and manifest.
    fn previous_live(&self) -> Option<(Arc<Manifest>, Arc<LiveHandles>)> {
        match &self.previous {
            Some(DatasetState::Live { manifest, open }) => {
                Some((Arc::clone(manifest), Arc::clone(open)))
            }
            _ => None,
        }
    }

    fn done(mut self, s: DatasetState) {
        self.previous = None;
        self.blind.end_build(&self.name, s);
    }
}

impl Drop for BuildGuard {
    fn drop(&mut self) {
        if let Some(p) = self.previous.take() {
            self.blind.end_build(&self.name, p);
        }
    }
}

/// Who may manage a dataset whose policy entry is gone (S3): the users and
/// approvers it was last built with. Written with every build.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Access {
    pub(crate) users: Vec<String>,
    /// The approvers in force then (the dataset's, or `[approval]`'s).
    pub(crate) approvers: Vec<String>,
}

/// What a build needs besides the snapshot.
struct BuildIn {
    ctx: Arc<Ctx>,
    /// The runtime the record is written on (from the blocking thread).
    rt: tokio::runtime::Handle,
    name: DatasetName,
    dir: DatasetDir,
    cfg: BlindDataset,
    k: u32,
    keys: KeySet,
    detector: Option<Arc<dyn NameDetector>>,
    access: Access,
    /// The build that was live, if any.
    prev: Option<Arc<Manifest>>,
    uid: u32,
    first: bool,
    started: Instant,
}

/// A build that went live.
struct Built {
    manifest: Arc<Manifest>,
    open: Arc<LiveHandles>,
}

/// Why a build did not go live.
enum BuildErr {
    /// Before the swap: `live/` and the state are as they were.
    Before(Refusal),
    /// After the swap: the new build is on disk but cannot be used; the
    /// dataset ends `NeedsRefresh`, never the old `Live` (ruling P47-21).
    After(Refusal),
}

/// The state a build that failed after its swap leaves.
fn after_swap(name: &DatasetName) -> DatasetState {
    DatasetState::NeedsRefresh(format!(
        "{name} was rebuilt but cannot be opened: saiife blind data refresh --dataset {name}"
    ))
}

/// Ruling P47-6: public values and the names the cloud sees are checked
/// for people's names. With no detector, a schema with public columns is
/// refused (fail closed); without public columns it proceeds.
fn name_check(
    name: &DatasetName,
    detector: Option<&dyn NameDetector>,
    schema: &Schema,
    public: &[PublicValues],
) -> Result<(), Refusal> {
    let has_public = schema
        .tables
        .iter()
        .any(|t| t.columns.iter().any(|c| c.class == ColumnClass::Public));
    let Some(d) = detector else {
        if has_public {
            return Err(unavailable(format!(
                "{name} has public columns, whose values are checked for names first: \
                 saiife blind ner fetch"
            )));
        }
        return Ok(());
    };
    let person = |text: &str| -> Result<bool, Refusal> {
        d.detect(text)
            .map(|spans| spans.iter().any(|s| s.label == SpanLabel::Person))
            .map_err(|e| match e {
                // Fixed texts and paths (an unsafe or missing helper):
                // not something a retry mends.
                DetectError::Unavailable(_) => unavailable(e.to_string()),
                DetectError::Failed => unavailable("the name detector failed: try again"),
            })
    };
    for t in &schema.tables {
        for c in &t.columns {
            if person(&schema.cloud_name(&t.name, Some(&c.name)))? {
                return Err(bad(format!(
                    "the name of {}.{} looks like a person's name: give it an alias",
                    t.name, c.name
                )));
            }
        }
        if person(&schema.cloud_name(&t.name, None))? {
            return Err(bad(format!(
                "the name of table {} looks like a person's name: give it an alias",
                t.name
            )));
        }
    }
    for pv in public {
        for v in &pv.passing {
            if person(v)? {
                return Err(bad(format!(
                    "{} is public but a value looks like a person's name: mark it quasi",
                    pv.column
                )));
            }
        }
    }
    Ok(())
}

/// `live/`'s files opened for asks, after `load_manifest` checked their
/// hashes (ruling P47-5: the manifest first; the opens verify nothing).
/// The snapshot is held under `held/` with the manifest's hash `m` (plan
/// 48 C2); no swap can come between: the caller holds the dataset (a
/// build, or the start's reopen).
fn open_handles(dir: &DatasetDir, keys: &KeySet, m: &Manifest) -> Result<LiveHandles, ShieldError> {
    let lexicon = Lexicon::open(&dir.lexicon())?;
    let index = KnownIndex::open(&dir.live(), keys.index_key())?;
    let allow = read_allow(&dir.live().join(ALLOW_FILE))?;
    let snapshot = HeldSnapshot::hold(
        &dir.snapshot(),
        &dir.root.join(HELD_DIR),
        m.snapshot_sha256.clone(),
    )
    .map_err(|_| ShieldError::Io("could not hold the snapshot for asks".into()))?;
    Ok(LiveHandles {
        lexicon: std::sync::Mutex::new(lexicon),
        index: Some(index),
        allow,
        snapshot,
    })
}

/// The build an ask runs on, fixed at the ask's begin (plan 48 C2, P47-37
/// I4): the live manifest (schema, public values, hash) and the handles
/// (lexicon, index, allow list, the held snapshot). A refresh swap after
/// this leaves all of it as it was; pass it to `calc::run`.
#[derive(Debug)]
pub struct LiveSnapshot {
    pub dataset: DatasetName,
    pub manifest: Arc<Manifest>,
    pub open: Arc<LiveHandles>,
}

impl LiveSnapshot {
    /// The build's schema.
    pub fn schema(&self) -> &Schema {
        &self.manifest.schema
    }

    /// The held snapshot file the calculator reads.
    pub fn held(&self) -> &HeldSnapshot {
        &self.open.snapshot
    }
}

impl AsRef<HeldSnapshot> for LiveSnapshot {
    fn as_ref(&self) -> &HeldSnapshot {
        self.held()
    }
}

/// The live build of `dataset` for an ask, or why there is none: busy while
/// it refreshes or is still opening ([`OPENING`]), unavailable when it
/// needs a refresh or was never built.
pub fn live_snapshot(ctx: &Ctx, dataset: &DatasetName) -> Result<Arc<LiveSnapshot>, Refusal> {
    let (manifest, open) = ctx.blind.live(dataset)?;
    Ok(Arc::new(LiveSnapshot {
        dataset: dataset.clone(),
        manifest,
        open,
    }))
}

fn classes_of(s: &Schema) -> Classes {
    let mut classes = Classes::default();
    for t in &s.tables {
        for c in &t.columns {
            classes.0.insert(format!("{}.{}", t.name, c.name), c.class);
        }
    }
    classes
}

/// The class baseline (R47-6). With a live build, a missing or unreadable
/// `classes.json` falls back to the live manifest's classes (ruling
/// P47-22): a lost file must not let a loosening through.
fn baseline_for(b: &BuildIn) -> Result<Classes, Refusal> {
    let read = read_small::<Classes>(&b.dir.root.join(CLASSES_FILE));
    let live = std::fs::symlink_metadata(b.dir.live()).is_ok();
    match (read, live) {
        (Ok(Some(c)), _) => Ok(c),
        (Ok(None), false) => Ok(Classes::default()),
        (Err(e), false) => Err(unavailable(format!("{CLASSES_FILE} cannot be read: {e}"))),
        (_, true) => {
            let m = match &b.prev {
                Some(m) => Arc::clone(m),
                None => Arc::new(load_manifest(&b.dir).map_err(|_| {
                    unavailable(format!(
                        "the class baseline of {0} cannot be read: \
                         saiife blind data rm --dataset {0} starts over",
                        b.name
                    ))
                })?),
            };
            Ok(classes_of(&m.schema))
        }
    }
}

/// Re-validates the dataset's approved methods against the new build `m`
/// (spec §2.1.1, plan 45). Returns the updated store (to be saved after the
/// swap) and the ids newly suspended. A broken method never refuses the
/// build; an unreadable methods file does (fail closed, fixed text).
///
/// Read-only here (the ids go in the build's record); the pass that saves
/// runs after the swap, under the dataset's methods lock ([`with_methods`]).
fn revalidate_methods(b: &BuildIn, m: &Manifest) -> Result<Vec<String>, Refusal> {
    let mut store = MethodStore::load(&b.dir.root.join(METHODS_FILE)).map_err(|_| {
        unavailable(format!(
            "{} was not changed: its approved methods cannot be read",
            b.name
        ))
    })?;
    let suspended = store
        .revalidate(&m.schema, &m.public)
        .into_iter()
        .filter(|(_, r)| r.is_err())
        .map(|(id, _)| id)
        .collect();
    Ok(suspended)
}

/// The methods-file text of a store that cannot be read.
fn methods_unreadable(name: &str) -> Refusal {
    unavailable(format!(
        "{name}: its approved methods cannot be read or saved"
    ))
}

/// Loads `<dataset>/methods.json`, applies `f` and saves it, all under the
/// dataset's methods lock (ruling P47-27: two writers never lose each
/// other's change). `f` is not run when the file cannot be read; nothing is
/// saved when `f` refuses. Blocking: call from a blocking thread, or use
/// [`with_methods`].
pub(crate) fn with_methods_blocking<T>(
    blind: &super::Blind,
    dataset: &DatasetName,
    f: impl FnOnce(&mut MethodStore) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    locked_methods(blind, dataset, |s| f(s).map(|t| (t, true)))
}

/// [`with_methods_blocking`] where `f` also says whether to save.
fn locked_methods<T>(
    blind: &super::Blind,
    dataset: &DatasetName,
    f: impl FnOnce(&mut MethodStore) -> Result<(T, bool), Refusal>,
) -> Result<T, Refusal> {
    let guard = blind.methods_lock(dataset);
    let _held = super::lock(&guard);
    let path = blind.dataset_dir(dataset).root.join(METHODS_FILE);
    let mut store = MethodStore::load(&path).map_err(|_| methods_unreadable(dataset.as_str()))?;
    let (out, save) = f(&mut store)?;
    if save {
        store
            .save(&path)
            .map_err(|_| methods_unreadable(dataset.as_str()))?;
    }
    Ok(out)
}

/// [`with_methods_blocking`] on a blocking thread: `f` gets the dataset's
/// store, loaded under the methods lock, and what it changed is saved
/// atomically before the lock is let go.
pub async fn with_methods<T: Send + 'static>(
    ctx: &Arc<Ctx>,
    dataset: &DatasetName,
    f: impl FnOnce(&mut MethodStore) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    let (ctx, dataset) = (Arc::clone(ctx), dataset.clone());
    tokio::task::spawn_blocking(move || with_methods_blocking(&ctx.blind, &dataset, f))
        .await
        .map_err(|_| unavailable("the methods change did not finish"))?
}

/// Records the build `m` before its swap (ruling P47-21): the index for the
/// scrub is the staged one. An error stops the build: nothing is swapped.
fn record_in_stage(b: &BuildIn, m: &Manifest, suspended: Vec<String>) -> Result<(), Refusal> {
    let index =
        KnownIndex::open(&b.dir.stage(), b.keys.index_key()).map_err(|e| shield_refusal(&e))?;
    let r = BlindRecord::Refresh {
        dataset: m.dataset.to_string(),
        snapshot_sha256: m.snapshot_sha256.clone(),
        rows: m
            .rows_bands
            .iter()
            .map(|(t, band)| (t.clone(), band.clone()))
            .collect(),
        index_entries: m.index.entries,
        ms: ms_since(b.started),
        suspended,
        first: b.first,
    };
    b.rt.block_on(audit::write(
        &b.ctx,
        b.uid,
        b.name.as_str(),
        r,
        Some(&index),
    ))
    .map_err(|e| {
        unavailable(format!(
            "{} was not changed: the build could not be recorded: {e}",
            b.name
        ))
    })
}

/// Builds the staged snapshot of `layout`, records it, swaps it live and
/// opens it (blocking).
fn build(b: BuildIn, layout: &Layout) -> Result<Built, BuildErr> {
    use BuildErr::{After, Before};
    let baseline = baseline_for(&b).map_err(Before)?;
    let grants = read_grants(&b.dir).map_err(Before)?;
    let (schema, _warnings, applied) = schema_for(&b.cfg, &b.name, layout, &baseline, &grants);
    let detector = b.detector.as_deref();
    // Before any work: a schema with public columns needs the detector.
    name_check(&b.name, detector, &schema, &[]).map_err(Before)?;
    write_private(&b.dir.root.join(ACCESS_FILE), &json_bytes(&b.access))
        .map_err(|e| Before(unavailable(format!("could not write {ACCESS_FILE}: {e}"))))?;
    let mut verdict: Option<Refusal> = None;

    let mut validate = |m: &Manifest| -> Result<(), String> {
        // P47-21 order: name check, re-validation, record.
        let r = name_check(&b.name, detector, &m.schema, &m.public)
            .and_then(|()| revalidate_methods(&b, m))
            .and_then(|suspended| record_in_stage(&b, m, suspended));
        r.map_err(|r| {
            verdict = Some(r);
            String::new()
        })
    };
    let (blind, name) = (Arc::clone(&b.ctx.blind), b.name.clone());
    let built = finish(
        &b.dir,
        &schema,
        b.k,
        &b.keys.index_key(),
        &mut validate,
        &mut |p| blind.progress(&name, p),
    );
    if let Err(e) = built {
        return Err(Before(verdict.unwrap_or_else(|| shield_refusal(&e))));
    }
    // Swapped: from here a failure leaves the dataset needing a refresh.
    let m = load_manifest(&b.dir).map_err(|e| After(shield_refusal(&e)))?;
    // The re-validation is saved now, on the file as it stands (an approval
    // made during the build is checked against the new schema too).
    locked_methods(&b.ctx.blind, &b.name, |store| {
        let failed = store
            .revalidate(&m.schema, &m.public)
            .iter()
            .any(|(_, r)| r.is_err());
        Ok(((), failed))
    })
    .map_err(After)?;
    let open = open_handles(&b.dir, &b.keys, &m).map_err(|e| After(shield_refusal(&e)))?;
    // The new baseline: the classes now in force; the grants used are spent.
    write_private(
        &b.dir.root.join(CLASSES_FILE),
        &json_bytes(&classes_of(&m.schema)),
    )
    .map_err(|e| After(unavailable(format!("could not write {CLASSES_FILE}: {e}"))))?;
    if !applied.is_empty() {
        let left = LoosenFile {
            grants: grants
                .into_iter()
                .enumerate()
                .filter(|(i, _)| !applied.contains(i))
                .map(|(_, g)| g)
                .collect(),
        };
        write_private(&b.dir.root.join(LOOSEN_FILE), &json_bytes(&left))
            .map_err(|e| After(unavailable(format!("could not write {LOOSEN_FILE}: {e}"))))?;
    }
    Ok(Built {
        manifest: Arc::new(m),
        open: Arc::new(open),
    })
}

/// Ends a build's guard by its result: live, as it was (before the swap),
/// or needing a refresh (after it). The refusal, if any.
fn end_build(
    guard: BuildGuard,
    name: &DatasetName,
    res: Result<Built, BuildErr>,
) -> Result<Arc<Manifest>, Refusal> {
    match res {
        Ok(built) => {
            let m = Arc::clone(&built.manifest);
            guard.done(DatasetState::Live {
                manifest: built.manifest,
                open: built.open,
            });
            Ok(m)
        }
        Err(BuildErr::Before(r)) => {
            drop(guard);
            Err(r)
        }
        Err(BuildErr::After(r)) => {
            guard.done(after_swap(name));
            Err(r)
        }
    }
}

/// The dataset's keys, made on its first build (or after a shred).
fn load_or_create(ctx: &Ctx, name: &DatasetName) -> Result<KeySet, Refusal> {
    match keys::load(ctx, name) {
        Ok(k) => Ok(k),
        Err(keys::KeyError::Missing) => keys::create(ctx, name).map_err(|e| e.refusal(name)),
        Err(e) => Err(e.refusal(name)),
    }
}

/// The commit's answer: names, bands and counts only.
fn summary(m: &Manifest, warnings: Vec<String>) -> Map<String, Value> {
    let mut a = Map::new();
    a.insert("dataset".into(), json!(m.dataset.as_str()));
    a.insert("built_at".into(), json!(m.built_at));
    a.insert("snapshot_sha256".into(), json!(m.snapshot_sha256));
    a.insert(
        "tables".into(),
        json!(m
            .rows_bands
            .iter()
            .map(|(t, b)| json!({"name": t, "rows_band": b}))
            .collect::<Vec<_>>()),
    );
    a.insert("index_entries".into(), json!(m.index.entries));
    a.insert(
        "public".into(),
        json!(m.public.iter().map(|p| &p.column).collect::<Vec<_>>()),
    );
    a.insert("warnings".into(), json!(warnings));
    a
}

fn ms_since(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn join_err(_: tokio::task::JoinError) -> Refusal {
    unavailable("the build stopped unexpectedly")
}

// -------------------------------------------------------------- ops ----

fn dataset_arg(args: &Map<String, Value>) -> Result<DatasetName, Refusal> {
    args.get("dataset")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("dataset is required"))?
        .parse()
        .map_err(|e: ShieldError| bad(e.to_string()))
}

fn manage_refusal(name: &DatasetName) -> Refusal {
    Refusal::new(
        ErrorCode::Forbidden,
        format!("only an admin or an approver of {name} may change its data"),
    )
}

/// R47-3 with the policy entry. Without one (S3): the users and approvers
/// the dataset was last built with; none known (or unreadable): admins only.
async fn may_manage(
    ctx: &Ctx,
    peer: &PeerCred,
    name: &DatasetName,
    cfg: Option<&BlindDataset>,
) -> bool {
    data_roles(ctx, peer, name, cfg).await.may_manage()
}

/// The peer's roles for `name`'s data ([`may_manage`]'s lists).
async fn data_roles(
    ctx: &Ctx,
    peer: &PeerCred,
    name: &DatasetName,
    cfg: Option<&BlindDataset>,
) -> Roles {
    match cfg {
        Some(c) => role(ctx, peer, Some(c)).await,
        None => {
            let p = ctx.blind.dataset_dir(name).root.join(ACCESS_FILE);
            let a = read_small::<Access>(&p).ok().flatten().unwrap_or_default();
            role_listed(ctx, peer, &a.users, &a.approvers).await
        }
    }
}

/// The identity of a source (S5): its kind and file name, or its database,
/// user and tables; a hash, no values.
fn source_id(src: &BlindSource) -> String {
    let v = match src {
        BlindSource::Csv { file_name }
        | BlindSource::Xlsx { file_name }
        | BlindSource::Sqlite { file_name } => json!([kind_of(src), base_name(file_name)]),
        BlindSource::Postgres {
            host,
            port,
            dbname,
            user,
            tables,
            ..
        } => json!(["postgres", host, port, dbname, user, tables]),
    };
    let d = ring::digest::digest(&ring::digest::SHA256, v.to_string().as_bytes());
    crate::api_ops::hex(d.as_ref())
}

fn file_source(kind: FileKind, file_name: String) -> BlindSource {
    match kind {
        FileKind::Csv => BlindSource::Csv { file_name },
        FileKind::Xlsx => BlindSource::Xlsx { file_name },
        FileKind::Sqlite => BlindSource::Sqlite { file_name },
    }
}

/// `blind.data.stage {dataset, kind, file_name?}` (+ one fd for a file
/// kind): the snapshot in `stage/` and the proposals. Records nothing.
pub async fn stage(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    args: &Map<String, Value>,
) -> Result<Value, Refusal> {
    let fds = conn.take_fds();
    let name = dataset_arg(args)?;
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("kind is required: csv, xlsx, sqlite or postgres"))?
        .to_string();
    let policy = policy_dataset(ctx, &name);
    if !may_manage(ctx, &conn.peer, &name, policy.as_ref().map(|p| &p.0)).await {
        return Err(manage_refusal(&name));
    }
    if let Some((cfg, _)) = &policy {
        if kind_of(&cfg.source) != kind {
            return Err(bad(format!(
                "{name} is a {} source in policy",
                kind_of(&cfg.source)
            )));
        }
    }
    let k = match &policy {
        Some((_, k)) => *k,
        None => ctx
            .policy()
            .system
            .map_or(saiife_policy::blind::DEFAULT_K, |s| {
                s.blind.k.unwrap_or(saiife_policy::blind::DEFAULT_K)
            }),
    };
    let input = match file_kind(&kind) {
        Some(fk) => {
            let policy_name = match policy.as_ref().map(|p| &p.0.source) {
                Some(
                    BlindSource::Csv { file_name }
                    | BlindSource::Xlsx { file_name }
                    | BlindSource::Sqlite { file_name },
                ) => Some(base_name(file_name)),
                _ => None,
            };
            let file_name = args
                .get("file_name")
                .and_then(Value::as_str)
                .map(base_name)
                .or(policy_name)
                .unwrap_or_else(|| format!("{name}.{kind}"));
            Input::File {
                kind: fk,
                file: one_file(fds, &kind)?,
                name: file_name,
            }
        }
        None if kind == "postgres" => {
            let Some((cfg, _)) = &policy else {
                return Err(not_in_policy(&name));
            };
            drop(fds);
            let guard = BuildGuard::begin(&ctx.blind, &name)?;
            let p = pg::pg_source(ctx, &cfg.source).await.map_err(unavailable)?;
            let id = source_id(&cfg.source);
            return run_stage(ctx, guard, name, Input::Pg(p), id, k).await;
        }
        None => return Err(bad("kind must be csv, xlsx, sqlite or postgres")),
    };
    let id = match &input {
        Input::File { kind, name, .. } => source_id(&file_source(*kind, name.clone())),
        Input::Pg(_) => String::new(),
    };
    let guard = BuildGuard::begin(&ctx.blind, &name)?;
    run_stage(ctx, guard, name, input, id, k).await
}

fn base_name(s: &str) -> String {
    Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data")
        .to_string()
}

async fn run_stage(
    ctx: &Arc<Ctx>,
    guard: BuildGuard,
    name: DatasetName,
    input: Input,
    source: String,
    k: u32,
) -> Result<Value, Refusal> {
    let dir = ctx.blind.dataset_dir(&name);
    let blind = Arc::clone(&ctx.blind);
    tokio::task::spawn_blocking(move || {
        // The state goes back to what it was when this is over.
        let _guard = guard;
        private_dir(&dir.root).map_err(|e| unavailable(format!("the dataset dir: {e}")))?;
        remove_entry(&dir.root.join(STAGED_FILE))
            .map_err(|e| unavailable(format!("could not clear {STAGED_FILE}: {e}")))?;
        remove_entry(&dir.root.join(SOURCE_FILE))
            .map_err(|e| unavailable(format!("could not clear {SOURCE_FILE}: {e}")))?;
        let mut input = input;
        let fp = match &mut input {
            Input::File { file, name, .. } => {
                fingerprint_of(file).map(|sha256| SourceFingerprint {
                    name: name.clone(),
                    sha256,
                })
            }
            Input::Pg(_) => None,
        };
        let (mut src, copy) = open_input(&dir, input)?;
        let info = stage_snapshot(&dir, src.as_mut(), &mut |p| blind.progress(&name, p))
            .map_err(|e| shield_refusal(&e));
        drop(src);
        drop(copy);
        let info = info?;
        let staged = Staged {
            source,
            snapshot_sha256: info.sha256.clone(),
            tables: info
                .tables
                .iter()
                .map(|(t, _, _, cols)| StagedTable {
                    name: t.clone(),
                    columns: cols.iter().map(|(c, _, ty)| (c.clone(), *ty)).collect(),
                })
                .collect(),
        };
        write_private(&dir.root.join(STAGED_FILE), &json_bytes(&staged))
            .map_err(|e| unavailable(format!("could not write {STAGED_FILE}: {e}")))?;
        if let Some(fp) = fp {
            write_private(&dir.root.join(SOURCE_FILE), &json_bytes(&fp))
                .map_err(|e| unavailable(format!("could not write {SOURCE_FILE}: {e}")))?;
        }
        let props = propose(&info.path, k).map_err(|e| shield_refusal(&e))?;
        let tables: Vec<Value> = info
            .tables
            .iter()
            .map(|(t, _, rows, _)| {
                let cols: Vec<Value> = props
                    .iter()
                    .filter(|p| &p.table == t)
                    .map(proposal_json)
                    .collect();
                json!({"name": t, "rows_band": rows_band(*rows), "columns": cols})
            })
            .collect();
        let mut a = Map::new();
        a.insert("tables".into(), Value::Array(tables));
        Ok(Value::Object(a))
    })
    .await
    .map_err(join_err)?
}

/// One column's proposal: classes, scores and counts, never a value.
fn proposal_json(p: &Proposal) -> Value {
    let mut c = Map::new();
    c.insert("name".into(), json!(p.column));
    c.insert("type".into(), json!(p.ty));
    c.insert("guess".into(), json!(p.guess.class));
    c.insert("confidence".into(), json!(p.guess.confidence));
    c.insert("uncertain".into(), json!(p.uncertain));
    if let Some(r) = p.public_refusal {
        c.insert("public_refusal".into(), json!(r));
    }
    if let Some(pv) = &p.public_preview {
        c.insert(
            "public_preview".into(),
            json!({"passing": pv.passing.len(), "total": pv.total_distinct}),
        );
    }
    Value::Object(c)
}

/// The users and approvers in force for `cfg` (kept for S3).
fn access_of(ctx: &Ctx, cfg: &BlindDataset) -> Access {
    Access {
        users: cfg.users.clone(),
        approvers: effective_approvers(ctx, cfg),
    }
}

/// `blind.data.commit {dataset}`: builds the staged snapshot with the
/// policy's classes, records `blind_refresh` (first) before the swap, then
/// swaps it live and writes `classes.json`. The dataset must be in the
/// policy in force, staged from the source the policy names.
pub async fn commit(
    ctx: &Arc<Ctx>,
    peer: &PeerCred,
    args: &Map<String, Value>,
) -> Result<Value, Refusal> {
    let name = dataset_arg(args)?;
    let started = Instant::now();
    let (cfg, k) = policy_dataset(ctx, &name).ok_or_else(|| not_in_policy(&name))?;
    if !may_manage(ctx, peer, &name, Some(&cfg)).await {
        return Err(manage_refusal(&name));
    }
    let guard = BuildGuard::begin(&ctx.blind, &name)?;
    let dir = ctx.blind.dataset_dir(&name);
    let nothing = || {
        bad(format!(
            "{name} has nothing staged: saiife blind data stage --dataset {name}"
        ))
    };
    let staged: Staged = read_small(&dir.root.join(STAGED_FILE))
        .map_err(|e| unavailable(format!("{STAGED_FILE} cannot be read: {e}")))?
        .ok_or_else(nothing)?;
    if !dir.stage().is_dir() {
        return Err(nothing());
    }
    if staged.source != source_id(&cfg.source) {
        return Err(bad(format!(
            "{name} was staged from another source than the policy names: \
             saiife blind data stage --dataset {name}"
        )));
    }
    let layout: Layout = staged
        .tables
        .into_iter()
        .map(|t| (t.name, t.columns))
        .collect();
    let keys = load_or_create(ctx, &name)?;
    let b = BuildIn {
        ctx: Arc::clone(ctx),
        rt: tokio::runtime::Handle::current(),
        name: name.clone(),
        dir: dir.clone(),
        access: access_of(ctx, &cfg),
        cfg,
        k,
        keys,
        detector: ctx.blind.detector(),
        prev: guard.previous_live().map(|p| p.0),
        uid: peer.uid,
        first: !guard.had_live(),
        started,
    };
    let res = tokio::task::spawn_blocking(move || build(b, &layout))
        .await
        .unwrap_or_else(|e| Err(BuildErr::After(join_err(e))));
    let m = end_build(guard, &name, res)?;
    ctx.blind.set_build_error(&name, None);
    let _ = remove_entry(&dir.root.join(STAGED_FILE));
    let w = warnings(ctx, &name);
    Ok(Value::Object(summary(&m, w)))
}

/// `blind.data.refresh {dataset}` (+ one fd for a file source): answers at
/// once; the build runs on a blocking task, `status` shows its phase, and
/// it records `blind_refresh` before its swap.
pub async fn refresh(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    args: &Map<String, Value>,
) -> Result<Value, Refusal> {
    let fds = conn.take_fds();
    let name = dataset_arg(args)?;
    let started = Instant::now();
    let (cfg, k) = policy_dataset(ctx, &name).ok_or_else(|| not_in_policy(&name))?;
    if !may_manage(ctx, &conn.peer, &name, Some(&cfg)).await {
        return Err(manage_refusal(&name));
    }
    let kind = kind_of(&cfg.source);
    let file = match &cfg.source {
        BlindSource::Csv { file_name }
        | BlindSource::Xlsx { file_name }
        | BlindSource::Sqlite { file_name } => Some((
            file_kind(kind).unwrap_or(FileKind::Csv),
            one_file(fds, kind)?,
            base_name(file_name),
        )),
        BlindSource::Postgres { .. } => {
            drop(fds);
            None
        }
    };
    let guard = BuildGuard::begin(&ctx.blind, &name)?;
    // An earlier failure is not this refresh's (plan 48 T5: the CLI reads
    // a failure from `status` while it waits).
    ctx.blind.set_build_error(&name, None);
    let keys = load_or_create(ctx, &name)?;
    let source = cfg.source.clone();
    let b = BuildIn {
        ctx: Arc::clone(ctx),
        rt: tokio::runtime::Handle::current(),
        name: name.clone(),
        dir: ctx.blind.dataset_dir(&name),
        access: access_of(ctx, &cfg),
        cfg,
        k,
        keys,
        detector: ctx.blind.detector(),
        prev: guard.previous_live().map(|p| p.0),
        uid: conn.peer.uid,
        first: !guard.had_live(),
        started,
    };
    // Plan 53 T4: a dataset with a running box gets one for the new build,
    // unless `[blind.calc] mode` is "process" (a leftover box warms none).
    let warm = super::calc::calc_mode(ctx) != CalcMode::Process
        && ctx
            .blind
            .calcboxes
            .status()
            .iter()
            .any(|b| b.dataset == name.as_str() && b.state == "running");
    let task_ctx = Arc::clone(ctx);
    let h = tokio::spawn(async move {
        let ctx = task_ctx;
        let name = b.name.clone();
        let input = match file {
            Some((kind, file, name)) => Ok(Input::File { kind, file, name }),
            None => pg::pg_source(&ctx, &source)
                .await
                .map(Input::Pg)
                .map_err(unavailable),
        };
        let res = match input {
            Err(r) => Err(BuildErr::Before(r)),
            Ok(input) => tokio::task::spawn_blocking(move || refresh_build(b, input))
                .await
                .unwrap_or_else(|e| Err(BuildErr::After(join_err(e)))),
        };
        // The failure first, then the state: a `status` in between never
        // shows the old build live as if this refresh had worked.
        if let Err(BuildErr::Before(r) | BuildErr::After(r)) = &res {
            ctx.blind.set_build_error(&name, Some(r.text.clone()));
        }
        let why = end_build(guard, &name, res).err().map(|r| r.text);
        if warm && why.is_none() {
            prewarm(&ctx, &name);
        }
        ctx.blind.set_build_error(&name, why);
    });
    ctx.blind.track_build(h);
    let mut a = Map::new();
    a.insert("started".into(), Value::Bool(true));
    Ok(Value::Object(a))
}

/// Starts the calculator box of `name`'s live build in the background
/// (plan 53 T4): never awaited; a failure leaves only the box records.
fn prewarm(ctx: &Arc<Ctx>, name: &DatasetName) {
    let Ok(snap) = live_snapshot(ctx, name) else {
        return;
    };
    let ctx = Arc::clone(ctx);
    tokio::spawn(async move {
        let boxes = &ctx.blind.calcboxes;
        boxes.prewarm(&ctx, &snap.dataset, snap.held()).await;
    });
}

/// The snapshot from `input`, then the build (blocking).
fn refresh_build(b: BuildIn, input: Input) -> Result<Built, BuildErr> {
    let before = BuildErr::Before;
    // This build replaces any staged one: a later commit must not pair an
    // old `staged.json` with this stage.
    remove_entry(&b.dir.root.join(STAGED_FILE))
        .map_err(|e| before(unavailable(format!("could not clear {STAGED_FILE}: {e}"))))?;
    let (mut src, copy) = open_input(&b.dir, input).map_err(before)?;
    let (blind, name) = (Arc::clone(&b.ctx.blind), b.name.clone());
    let info = stage_snapshot(&b.dir, src.as_mut(), &mut |p| blind.progress(&name, p))
        .map_err(|e| shield_refusal(&e));
    drop(src);
    drop(copy);
    let info = info.map_err(before)?;
    let layout: Layout = info
        .tables
        .iter()
        .map(|(t, _, _, cols)| {
            (
                t.clone(),
                cols.iter().map(|(c, _, ty)| (c.clone(), *ty)).collect(),
            )
        })
        .collect();
    build(b, &layout)
}

/// The refusal of a `blind.data.rm` that would shred keys with no touch
/// (spec §6.3): `saiife blind data rm` takes the `blind:keys` touch.
pub fn rm_needs_touch(name: &DatasetName) -> String {
    format!(
        "removing {name} deletes its stand-in keys, which needs a touch (blind:keys): saiife blind data rm --dataset {name}"
    )
}

/// `blind.data.rm {dataset}`: removes a dataset that has no keys (a build
/// that failed, keys deleted already). A dataset with keys is refused
/// ([`rm_needs_touch`]): its removal is crypto-shredding, the `data_rm`
/// purpose of `blind.touch.begin` (plan 48 final review I1).
pub async fn rm(
    ctx: &Arc<Ctx>,
    peer: &PeerCred,
    args: &Map<String, Value>,
) -> Result<Value, Refusal> {
    let name = dataset_arg(args)?;
    rm_as(ctx, peer, &name, None).await
}

/// Whether `peer` may remove `name` (R47-3; S3 without a policy entry).
pub(crate) async fn may_rm(ctx: &Ctx, peer: &PeerCred, name: &DatasetName) -> bool {
    let cfg = policy_dataset(ctx, name).map(|p| p.0);
    may_manage(ctx, peer, name, cfg.as_ref()).await
}

/// The removal: records `blind_keys` (delete, "dataset removed", with the
/// `touch` when one was taken), shreds the keys (R47-2) and removes the
/// dataset's directory. Without a touch, a dataset with keys is refused.
/// A dataset that is not there is not an error. Once the keys are being
/// shredded the dataset never shows `Live` again, whatever fails.
pub(crate) async fn rm_as(
    ctx: &Arc<Ctx>,
    peer: &PeerCred,
    name: &DatasetName,
    touch: Option<String>,
) -> Result<Value, Refusal> {
    let name = name.clone();
    if !may_rm(ctx, peer, &name).await {
        return Err(manage_refusal(&name));
    }
    let mut guard = BuildGuard::begin(&ctx.blind, &name)?;
    let dir = ctx.blind.dataset_dir(&name);
    let mut a = Map::new();
    if std::fs::symlink_metadata(&dir.root).is_err() {
        guard.done(DatasetState::Absent);
        a.insert("removed".into(), Value::Bool(false));
        return Ok(Value::Object(a));
    }
    // I1 (spec §6.3): shredding keys takes a touch; checked under the
    // build guard, so no build makes keys meanwhile.
    if touch.is_none() && keys::present(ctx, &name) {
        return Err(Refusal::new(ErrorCode::Forbidden, rm_needs_touch(&name)));
    }
    let version = keys::load(ctx, &name).map_or(0, |k| k.version);
    let live = guard.previous_live().map(|p| p.1);
    // The record first: a removal that cannot be recorded does not happen.
    audit::write(
        ctx,
        peer.uid,
        name.as_str(),
        BlindRecord::Keys {
            dataset: name.to_string(),
            action: "delete",
            version,
            touch,
            reason: Some("dataset removed"),
        },
        live.as_ref().and_then(|h| h.index.as_ref()),
    )
    .await
    .map_err(|e| unavailable(format!("the removal of {name} could not be recorded: {e}")))?;
    drop(live);
    // From here the old build is gone for asks, whatever fails (I1).
    guard.previous = Some(DatasetState::NeedsRefresh(format!(
        "{name} was being removed: saiife blind data rm --dataset {name}"
    )));
    keys::shred(ctx, &name).map_err(|e| e.refusal(&name))?;
    let root = dir.root.clone();
    let removed = tokio::task::spawn_blocking(move || {
        remove_entry(&root)?;
        match root.parent() {
            Some(p) => crate::fsx::sync_dir(p),
            None => Ok(()),
        }
    })
    .await;
    // Plan 53 T4: the calculator boxes stop and their data images go
    // before the answer, whether or not the dir went.
    ctx.blind.calcboxes.forget(ctx, &name).await;
    removed
        .map_err(join_err)?
        .map_err(|e| unavailable(format!("could not remove {name}: {e}")))?;
    guard.done(DatasetState::Absent);
    ctx.blind.set_build_error(&name, None);
    a.insert("removed".into(), Value::Bool(true));
    Ok(Value::Object(a))
}

// ------------------------------------------------------------ start ----

/// The state of a dataset found on disk at start: live when its manifest,
/// keys and files open; otherwise why not (never unkeyed).
fn reopen(ctx: &Ctx, name: &DatasetName) -> DatasetState {
    let dir = ctx.blind.dataset_dir(name);
    if std::fs::symlink_metadata(dir.live()).is_err() {
        return DatasetState::Absent;
    }
    let again = format!("saiife blind data refresh --dataset {name}");
    // Once, before the opens (ruling P47-5).
    let m = match load_manifest(&dir) {
        Ok(m) => m,
        Err(e) => {
            return DatasetState::NeedsRefresh(format!("{name} cannot be opened ({e}): {again}"))
        }
    };
    if m.v < MANIFEST_VERSION {
        return DatasetState::NeedsRefresh(format!(
            "{name} was built by an older saiife that counted rows, not people: {again}"
        ));
    }
    let keys = match keys::load(ctx, name) {
        Ok(k) => k,
        Err(e) => return DatasetState::NeedsRefresh(e.refusal(name).text),
    };
    match open_handles(&dir, &keys, &m) {
        Ok(open) => DatasetState::Live {
            manifest: Arc::new(m),
            open: Arc::new(open),
        },
        Err(e) => DatasetState::NeedsRefresh(format!("{name} cannot be opened ({e}): {again}")),
    }
}

/// Debug builds only: each background reopen waits this many ms first
/// (a slow re-hash, for the `opening` state's tests).
pub const REOPEN_MS_SEAM: &str = "SAIIFE_TEST_BLIND_REOPEN_MS";

/// At daemon start (plan 48 C2, P47-37 I3): the daemon serves first. Now,
/// before serving: the SQLite copy a crash left in a dataset's `import/`
/// (real data) and the held snapshot names a crash left in `held/` go, and
/// each dataset with a live build becomes [`DatasetState::Opening`]. Then
/// a background thread reopens them one at a time (manifest re-hash, keys,
/// files): live, or why not. The handle is that thread (tests join it);
/// None when no thread could start and the reopen ran here instead.
pub fn reopen_all(ctx: &Arc<Ctx>) -> Option<std::thread::JoinHandle<()>> {
    let mut opening = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ctx.blind.root.join("datasets")) {
        for e in rd.flatten() {
            let Some(name) = e
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<DatasetName>().ok())
            else {
                continue;
            };
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if remove_entry(&e.path().join(IMPORT_DIR)).is_err() {
                eprintln!(
                    "saiifed: blind: warning: a left-over import copy of {name} could not be removed"
                );
            }
            if remove_entry(&e.path().join(HELD_DIR)).is_err() {
                eprintln!(
                    "saiifed: blind: warning: the left-over snapshot names of {name} could not be removed"
                );
            }
            if std::fs::symlink_metadata(ctx.blind.dataset_dir(&name).live()).is_ok() {
                ctx.blind.begin_open(&name);
                opening.push(name);
            }
        }
    }
    #[cfg(debug_assertions)]
    let hold = std::env::var(REOPEN_MS_SEAM)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(std::time::Duration::from_millis);
    let names = opening.clone();
    let c = Arc::clone(ctx);
    let work = move || {
        for name in opening {
            #[cfg(debug_assertions)]
            if let Some(d) = hold {
                std::thread::sleep(d);
            }
            let s = reopen(&c, &name);
            c.blind.end_open(&name, s);
        }
    };
    match std::thread::Builder::new()
        .name("saiife-blind-reopen".into())
        .spawn(work)
    {
        Ok(h) => Some(h),
        Err(_) => {
            // No thread: open them here, as before plan 48 (a slow start,
            // never a dataset left `Opening`).
            for name in names {
                let s = reopen(ctx, &name);
                ctx.blind.end_open(&name, s);
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_name_tables_not_values() {
        let e = ShieldError::Source {
            file: "policy".into(),
            table: Some("invoices".into()),
            column: None,
            row: None,
            why: NO_IDENTIFIER,
        };
        let r = shield_refusal(&e);
        assert_eq!(r.code, ErrorCode::BadRequest);
        assert_eq!(
            r.text,
            "table invoices holds personal data but no column identifies the person; \
             choose the column that identifies the person"
        );
        assert_eq!(
            shield_refusal(&ShieldError::Io("x".into())).code,
            ErrorCode::Unavailable
        );
    }

    #[test]
    fn classes_round_trip() {
        let mut c = Classes::default();
        c.0.insert("t.a".into(), ColumnClass::FreeText);
        let b = json_bytes(&c);
        assert_eq!(
            serde_json::from_slice::<Value>(&b).unwrap(),
            json!({"t.a": "free_text"})
        );
        assert_eq!(serde_json::from_slice::<Classes>(&b).unwrap(), c);
        assert_eq!(parse_class("free_text"), ColumnClass::FreeText);
        assert_eq!(parse_class("nonsense"), ColumnClass::Sensitive);
    }
}
