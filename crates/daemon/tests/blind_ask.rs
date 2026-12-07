//! Data Shield asks up to the method preview (plan 48 Task 1; R48-1,
//! R48-2, R48-2a, R48-5; controller rulings R-C2, R-C4, R-C5, R-C8 to
//! R-C11). A personal-mode context in `$SAIIFE_TEST_TMP`; the dataset is
//! plan 43's synthetic fixture (made-up people only) with three rows set by
//! hand, committed through the plan 47 ops; the planner is a scripted fake
//! and the name detector a fixed list.
#![cfg(target_os = "linux")]

#[path = "common/bins.rs"]
mod bins;
#[cfg(feature = "calc-box")]
#[path = "common/calcbox.rs"]
mod calcbox_fx;
#[path = "../../shield/tests/fixtures.rs"]
mod fixtures;

use saiife_audit::{ChainWriter, WriterOptions};
use saiife_daemon::audit_query::{self, Scope};
use saiife_daemon::blind::model::FakePlanner;
use saiife_daemon::blind::{ask, DatasetState};
use saiife_daemon::ops::{Conn, Ctx, CtxInit, Mode, PolicyState};
use saiife_daemon::vault;
use saiife_daemon::writer::{self, WriterConfig};
use saiife_ipc::msg::{
    Request, OP_BLIND_ASK, OP_BLIND_ASK_ANSWER, OP_BLIND_DATA_COMMIT, OP_BLIND_DATA_REFRESH,
    OP_BLIND_DATA_STAGE, OP_BLIND_PREFS_SET,
};
use saiife_ipc::peer::PeerCred;
use saiife_policy::{Directory, FixedDirectory, Fsync};
use saiife_shield::dataset::{stage_snapshot, DatasetDir, Phase};
use saiife_shield::lexicon::MAX_CANDIDATES;
use saiife_shield::methods::{method_id, ApprovedMethod, MethodStatus, MethodStore};
use saiife_shield::ner::{ListDetector, SpanLabel};
use saiife_shield::plan::PlanReply;
use saiife_shield::preview::preview;
use saiife_shield::question::{self, template_key};
use saiife_shield::schema::{Bound, DatasetName, Lang, Param, ParamType};
use saiife_shield::sql::{validate, IDENTIFIER_OUTPUT_REASON};
use serde_json::{json, Value};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const OWN: u32 = 1000;
const OTHER: u32 = 1001;
const PASSWD: &str = "me:x:1000:1000::/home/me:/bin/sh\nyou:x:1001:1001::/home/you:/bin/sh\n";

/// [`PASSWD`] and `u0`..`u15` (uids 2000..2015), for the daemon-wide cap.
fn passwd() -> String {
    let mut s = PASSWD.to_string();
    for i in 0..16 {
        s.push_str(&format!(
            "u{i}:x:{u}:{u}::/home/u{i}:/bin/sh\n",
            u = 2000 + i
        ));
    }
    s
}

/// The balance method and its template (cloud names: no aliases here).
const M_BAL: &str = "SELECT SUM(i.amount) AS owed, COUNT(*) AS n FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1";
const T_BAL: &str = "{param(p1)} owes {money(owed)} across {int(n)} invoices.";
/// A count over an amount threshold.
const M_OVER: &str = "SELECT COUNT(*) AS n FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.amount > :p2";
const T_OVER: &str = "{param(p1)} has {int(n)} invoices over {param(p2)}.";

const Q_SOREN: &str = "What is the balance of Søren Østergård?";
const Q_ANNA: &str = "What is the balance of Anna Berg?";
const Q_TYPO: &str = "What is the balance of Søren Østergåd?";
const Q_STRANGER: &str = "What is the balance of Zed Quorra?";

fn scratch() -> tempfile::TempDir {
    let base = std::env::var_os("SAIIFE_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    std::fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

struct Fx {
    /// A test that builds a context outside the box tests holds the
    /// environment shared, so no box test's seams change under it.
    #[cfg(feature = "calc-box")]
    _env: Option<calcbox_fx::EnvHold>,
    ctx: Arc<Ctx>,
    audit: PathBuf,
    root: PathBuf,
    sqlite: PathBuf,
}

/// Plan 43's fixture with three customers set by hand: 1 Søren Østergård
/// (København), 2 Anna Berg (Aarhus), 3 Anna Berg (Odense). Any other row
/// with one of those names is renamed, so the names are unique as stated.
/// Task 2: 21 customers named Ida Holm (more than a pick list holds); the
/// invoices of 1 to 3 are set by hand: Søren has [`SOREN_INVOICES`] (one a
/// day from 2025-01-01), Anna of Aarhus 3 open ones of 18,420.00 together
/// and a paid one, with a credit limit of 15,000.00, and Anna of Odense
/// none.
fn fixture_sqlite(root: &Path) -> PathBuf {
    let csv = root.join("csv");
    std::fs::create_dir_all(&csv).unwrap();
    fixtures::write_fixture(&csv, 300, 11).unwrap();
    let path = csv.join("customers.csv");
    let mut rd = csv::Reader::from_path(&path).unwrap();
    let head = rd.headers().unwrap().clone();
    let mut rows: Vec<Vec<String>> = rd
        .records()
        .map(|r| r.unwrap().iter().map(str::to_string).collect())
        .collect();
    for r in rows.iter_mut() {
        if (r[1] == "Søren" && r[2] == "Østergård")
            || (r[1] == "Anna" && r[2] == "Berg")
            || (r[1] == "Ida" && r[2] == "Holm")
        {
            r[2] = "Hansen".into();
        }
    }
    for r in rows.iter_mut().skip(10).take(MAX_CANDIDATES + 1) {
        r[1] = "Ida".into();
        r[2] = "Holm".into();
    }
    // Plan 49 R49-1: three names one letter from "Mija Quistgaard".
    for (r, first) in rows.iter_mut().skip(QUIST_ROWS).zip(QUIST) {
        r[1] = first.into();
        r[2] = "Quistgaard".into();
    }
    // T9b fix round: four names one letter from "Mija Quistrup", each in
    // its own city, so a 4th as close as the 3rd sets `more`.
    for (r, (first, city)) in rows.iter_mut().skip(QUISTRUP_ROWS).zip(QUISTRUP) {
        r[1] = first.into();
        r[2] = "Quistrup".into();
        r[5] = city.into();
    }
    rows[1][9] = "15000.00".into();
    // Plan 49 T9a: Søren has no phone (an empty hidden cell).
    rows[0][4] = String::new();
    for (i, (first, last, city)) in [
        ("Søren", "Østergård", "København"),
        ("Anna", "Berg", "Aarhus"),
        ("Anna", "Berg", "Odense"),
    ]
    .into_iter()
    .enumerate()
    {
        rows[i][1] = first.into();
        rows[i][2] = last.into();
        rows[i][5] = city.into();
    }
    let mut w = csv::Writer::from_path(&path).unwrap();
    w.write_record(&head).unwrap();
    for r in &rows {
        w.write_record(r).unwrap();
    }
    w.flush().unwrap();
    drop(w);
    set_invoices(&csv.join("invoices.csv"));
    let mut src = fixtures::MultiSource::csv_dir(&csv).unwrap();
    let dir = DatasetDir {
        root: root.join("make").join("crm"),
    };
    let info = stage_snapshot(&dir, &mut src, &mut |_| {}).unwrap();
    let out = root.join("crm.sqlite");
    std::fs::copy(&info.path, &out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
    out
}

/// Søren's invoices (more than the 100-row list cap).
const SOREN_INVOICES: usize = 250;

/// The invoices of customers 1 to 3 as [`fixture_sqlite`] says.
fn set_invoices(path: &Path) {
    let mut rd = csv::Reader::from_path(path).unwrap();
    let head = rd.headers().unwrap().clone();
    let mut rows: Vec<Vec<String>> = rd
        .records()
        .map(|r| r.unwrap().iter().map(str::to_string).collect())
        .filter(|r: &Vec<String>| !["1", "2", "3"].contains(&r[1].as_str()))
        .collect();
    let mut id = 100_000;
    let mut add = |cid: &str, amount: &str, status: &str, issued: &str| {
        id += 1;
        let r = [&id.to_string(), cid, amount, status, issued, ""];
        rows.push(r.iter().map(|s| s.to_string()).collect());
    };
    for (amount, issued) in [
        ("6000.00", "2025-02-03"),
        ("7000.00", "2025-03-04"),
        ("5420.00", "2025-04-05"),
    ] {
        add("2", amount, "open", issued);
    }
    add("2", "999.00", "paid", "2025-01-02");
    let day0 = 20_089; // 2025-01-01, in days since 1970-01-01
    for n in 0..SOREN_INVOICES {
        let status = if n % 2 == 0 { "paid" } else { "open" };
        add(
            "1",
            &format!("{}.00", 100 + n),
            status,
            &iso_day(day0 + n as i64),
        );
    }
    let mut w = csv::Writer::from_path(path).unwrap();
    w.write_record(&head).unwrap();
    for r in &rows {
        w.write_record(r).unwrap();
    }
    w.flush().unwrap();
}

/// `YYYY-MM-DD` of a day number (days since 1970-01-01).
fn iso_day(days: i64) -> String {
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

const COLUMNS: &[(&str, &str)] = &[
    ("customers.id", "identifier"),
    ("customers.first_name", "identifier"),
    ("customers.last_name", "identifier"),
    ("customers.email", "identifier"),
    ("customers.phone", "identifier"),
    ("customers.city", "quasi"),
    ("customers.postcode", "quasi"),
    ("customers.birth_date", "quasi"),
    ("customers.segment", "quasi"),
    ("customers.credit_limit", "sensitive"),
    ("customers.ref_code", "identifier"),
    ("invoices.id", "identifier"),
    ("invoices.customer_id", "identifier"),
    ("invoices.amount", "sensitive"),
    // Public (k-floor values): a method may name `'open'` (plan 48 T2).
    ("invoices.status", "public"),
    ("invoices.issued", "quasi"),
    ("invoices.notes", "free_text"),
];

/// `[blind.ner]` pinning three files by sha256 (R-C8); never fetched here.
fn ner_section() -> String {
    let h = "a".repeat(64);
    format!(
        "[blind.ner]\nmodel_url = \"https://example.invalid/model.onnx\"\nmodel_sha256 = \"{h}\"\n\
         vocab_url = \"https://example.invalid/vocab.txt\"\nvocab_sha256 = \"{h}\"\n\
         labels_url = \"https://example.invalid/labels.json\"\nlabels_sha256 = \"{h}\"\n\n"
    )
}

/// The policy naming `crm`; the customers entity shows its city and its
/// email (an Identifier `show` column, never shown: R-C2).
fn policy_text(ner: bool, extra: &str) -> String {
    let mut s = String::from("version = 2\n\n");
    if ner {
        s.push_str(&ner_section());
    }
    s.push_str(
        "[[blind.dataset]]\nname = \"crm\"\n\
         source = { kind = \"sqlite\", file_name = \"crm.sqlite\" }\n",
    );
    s.push_str(extra);
    s.push_str("\n[blind.dataset.columns]\n");
    for (c, class) in COLUMNS {
        s.push_str(&format!("\"{c}\" = {{ class = \"{class}\" }}\n"));
    }
    s.push_str(
        "\n[[blind.dataset.entity]]\ntable = \"customers\"\nkey = \"id\"\n\
         names = [\"first_name\", \"last_name\"]\nshow = [\"city\", \"email\"]\n\
         word = \"customer\"\nword_da = \"kunde\"\n",
    );
    s
}

fn set_policy(f: &Fx, text: &str) {
    let path = f.root.join("config.toml");
    std::fs::write(&path, text).unwrap();
    let l = saiife_policy::load_system(&path).unwrap();
    *f.ctx.policy.lock().unwrap() =
        PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
}

fn detector() -> Arc<ListDetector> {
    Arc::new(ListDetector::new(&[
        ("Søren Østergåd", SpanLabel::Person),
        ("Zed Quorra", SpanLabel::Person),
    ]))
}

/// A personal context with `crm` live, the detector set and `replies` as
/// the planner's script.
async fn fx(root: &Path, replies: &[String]) -> Fx {
    fx_mode(root, replies, Mode::Personal, "").await
}

/// [`fx`] in `mode` with `extra` dataset keys (users, approvers). Locked:
/// the daemon is uid 999; `me` (1000) and `you` (1001) are peers.
async fn fx_mode(root: &Path, replies: &[String], mode: Mode, extra: &str) -> Fx {
    fx_full(root, replies, mode, extra, None).await
}

/// [`fx`] with an image store and `[blind.calc]` set to `calc` (plan 53).
async fn fx_calc(root: &Path, replies: &[String], calc: &str) -> Fx {
    fx_full(root, replies, Mode::Personal, "", Some(calc)).await
}

async fn fx_full(
    root: &Path,
    replies: &[String],
    mode: Mode,
    extra: &str,
    calc: Option<&str>,
) -> Fx {
    // the box tests (`fx_calc`) hold the environment exclusively already
    #[cfg(feature = "calc-box")]
    let env = calc.is_none().then(calcbox_fx::env_shared);
    let audit = root.join("audit");
    std::fs::create_dir_all(&audit).unwrap();
    let state = root.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: mode.as_str().into(),
            saiife: "test".into(),
            key: None,
        },
    )
    .unwrap();
    let cfg = WriterConfig {
        checkpoint_every: 1000,
        checkpoint_interval: Duration::from_secs(900),
        fsync: Fsync::Always,
    };
    let (handle, _join) = writer::spawn(cw, cfg, None).unwrap();
    let dirs: Arc<dyn Directory + Send + Sync> = Arc::new(FixedDirectory::from_text(&passwd(), ""));
    let ctx = Arc::new(Ctx::new(CtxInit {
        audit_dir: audit.clone(),
        mode,
        own_uid: if mode == Mode::Personal { OWN } else { 999 },
        own_user: "me".into(),
        vault: vault::open_with_key(Zeroizing::new([5; 32]), &state.join("vault/vault.bin")),
        box_images: calc.map(|_| image_paths(&state)),
        ..CtxInit::minimal(handle, cfg, dirs, &state)
    }));
    calc_seam();
    let sqlite = fixture_sqlite(root);
    let f = Fx {
        #[cfg(feature = "calc-box")]
        _env: env,
        ctx,
        audit,
        root: root.to_path_buf(),
        sqlite,
    };
    f.ctx.blind.set_test_detector(Some(detector()));
    script(&f, replies);
    let mut text = policy_text(true, extra);
    if let Some(c) = calc {
        text.push_str(&format!("\n[blind.calc]\n{c}"));
    }
    set_policy(&f, &text);
    let v = stage(&f).await;
    assert!(v.get("error").is_none(), "{v}");
    let v = call(&f, OP_BLIND_DATA_COMMIT, json!({"dataset": "crm"}), vec![]).await;
    assert!(v.get("error").is_none(), "{v}");
    f
}

fn script(f: &Fx, replies: &[String]) {
    f.ctx
        .blind
        .set_test_planner(Some(Arc::new(FakePlanner::new(replies.to_vec()))));
}

fn reply(method: &str, template: &str, intent: &str) -> String {
    json!({"method": method, "template": template, "intent": intent}).to_string()
}

fn balance() -> String {
    reply(M_BAL, T_BAL, "sums the invoices of the customer")
}

fn peer(uid: u32) -> PeerCred {
    PeerCred {
        uid,
        gid: uid,
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    }
}

fn fd_of(p: &Path) -> OwnedFd {
    OwnedFd::from(std::fs::File::open(p).unwrap())
}

async fn call_as(f: &Fx, uid: u32, op: &str, args: Value, fds: Vec<OwnedFd>) -> Value {
    let conn = Conn::new(peer(uid), None);
    conn.fds.lock().unwrap().extend(fds);
    let Value::Object(args) = args else {
        panic!("args")
    };
    let req = Request {
        id: 7,
        op: op.into(),
        args,
    };
    // Boxed: the op's future is large in a debug build, and a test that
    // makes many calls keeps each call site's in its own future, on the
    // test thread's stack (2 MiB).
    Box::pin(saiife_daemon::blind::ops::handle(&f.ctx, &conn, req)).await
}

async fn call(f: &Fx, op: &str, args: Value, fds: Vec<OwnedFd>) -> Value {
    call_as(f, OWN, op, args, fds).await
}

async fn stage(f: &Fx) -> Value {
    call(
        f,
        OP_BLIND_DATA_STAGE,
        json!({"dataset": "crm", "kind": "sqlite", "file_name": "crm.sqlite"}),
        vec![fd_of(&f.sqlite)],
    )
    .await
}

/// `blind.ask` in English: (ask id, step).
async fn ask_q(f: &Fx, q: &str) -> (String, Value) {
    ask_with(f, json!({"question": q, "dataset": "crm", "lang": "en"})).await
}

async fn ask_with(f: &Fx, args: Value) -> (String, Value) {
    let v = call(f, OP_BLIND_ASK, args, vec![]).await;
    assert!(v.get("error").is_none(), "{v}");
    (v["ask"].as_str().unwrap().to_string(), v["step"].clone())
}

async fn answer_as(f: &Fx, uid: u32, id: &str, a: Value) -> Value {
    call_as(
        f,
        uid,
        OP_BLIND_ASK_ANSWER,
        json!({"ask": id, "answer": a}),
        vec![],
    )
    .await
}

async fn answer(f: &Fx, id: &str, a: Value) -> Value {
    let v = answer_as(f, OWN, id, a).await;
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(v["ask"], id, "{v}");
    v["step"].clone()
}

fn err(v: &Value) -> (String, String) {
    (
        v["error"].as_str().unwrap_or_default().to_string(),
        v["message"].as_str().unwrap_or_default().to_string(),
    )
}

fn records(f: &Fx, kind: &str) -> Vec<Value> {
    let q = audit_query::parse(&serde_json::Map::new()).unwrap();
    audit_query::run(&f.audit, Scope::All, &q)
        .unwrap()
        .records
        .into_iter()
        .filter(|r| r["kind"] == kind)
        .collect()
}

fn raw_dir(dir: &Path) -> String {
    let mut out = String::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd {
        let p = e.unwrap().path();
        if p.is_file() {
            out.push_str(&String::from_utf8_lossy(&std::fs::read(&p).unwrap()));
        }
    }
    out
}

fn outbox(f: &Fx) -> Vec<Value> {
    raw_dir(&f.ctx.blind.root.join("outbox"))
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect()
}

/// The envelope (the user message's content) of an outbox entry.
fn envelope_of(entry: &Value) -> Value {
    let body: Value = serde_json::from_str(entry["body"].as_str().unwrap()).unwrap();
    serde_json::from_str(body["messages"][0]["content"].as_str().unwrap()).unwrap()
}

fn crm() -> DatasetName {
    "crm".parse().unwrap()
}

/// The image store under a state dir (plan 53).
fn image_paths(state: &Path) -> saiife_daemon::box_images::ImagePaths {
    saiife_daemon::box_images::ImagePaths {
        records: state.join("image-records"),
        images: state.join("images"),
    }
}

/// The draft plan 44 makes of `q` on the live build (for its template key).
fn draft_of(f: &Fx, q: &str) -> question::Draft {
    let (m, h) = f.ctx.blind.live(&crm()).unwrap();
    let lex = h.lexicon.lock().unwrap();
    match question::parameterize(q, Some(Lang::En), &m.schema, &lex, &*detector()).unwrap() {
        question::Step::Ready(d) | question::Step::Ask(d) => d,
        question::Step::Refuse(_) => panic!("refused"),
    }
}

fn approved(f: &Fx, q: &str, method: &str, template: &str, status: MethodStatus) -> String {
    let (key, tags) = template_key(&draft_of(f, q));
    let id = method_id(&key, 1);
    let m = ApprovedMethod {
        id: id.clone(),
        version: 1,
        dataset: crm(),
        lang: Lang::En,
        template_key: key,
        param_tags: tags,
        reply: PlanReply {
            method: method.into(),
            template: template.into(),
            checks: vec![],
            intent: "approved".into(),
            needs_judgment: false,
            context: vec![],
        },
        preview_mac: "0".repeat(64),
        approved_by: "me".into(),
        approved_at: "2026-11-18T00:00:00Z".into(),
        touch: "soft 1".into(),
        status,
    };
    let path = f.ctx.blind.dataset_dir(&crm()).root.join("methods.json");
    let mut store = MethodStore::load(&path).unwrap();
    store.methods.push(m);
    store.save(&path).unwrap();
    id
}

/// What plan 45 makes the preview of `method` with one customer named as
/// R-C2 says (the user's words, then the city).
fn plan45_preview(f: &Fx, method: &str, key: i64, display: &str) -> String {
    let (m, _) = f.ctx.blind.live(&crm()).unwrap();
    let ps = vec![Param {
        name: "p1".into(),
        ty: ParamType::Entity {
            table: "customers".into(),
            word: "customer".into(),
        },
        bound: Some(Bound::Keys(vec![key])),
        display: display.into(),
        role: None,
    }];
    let v = validate(method, &m.schema, &m.public, &ps).unwrap();
    preview(&v, &ps, &m.schema, Lang::En).text
}

fn assert_refused(step: &Value, code: &str, reason: &str) {
    assert_eq!(step["kind"], "refused", "{step}");
    assert_eq!(step["code"], code, "{step}");
    assert_eq!(step["reason"], reason, "{step}");
    assert!(
        step["head"].as_str().is_some_and(|h| !h.is_empty()),
        "{step}"
    );
}

// ---------------------------------------------------------------- tests ----

#[tokio::test]
async fn ready_question_reaches_preview() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(id.len(), 32, "16 random bytes in hex: {id}");
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(step["kind"], "preview", "{step}");
    let want = plan45_preview(&f, M_BAL, 1, "Søren Østergård, København");
    assert_eq!(step["text"], want.as_str());
    assert!(
        !want.contains("#1") && !want.contains("example.invalid"),
        "{want}"
    );
    assert_eq!(step["planner_says"], "sums the invoices of the customer");
    assert!(step.get("approved").is_none(), "{step}");
    assert!(step.get("envelope").is_none(), "{step}");
    assert_eq!(step["sent"]["params"], 1);
    assert_eq!(step["sent"]["personal_values"], 0);
    assert_eq!(step["sent"]["tables"], 2);
    // One request, recorded as plan 47 sends it.
    let ob = outbox(&f);
    assert_eq!(ob.len(), 1);
    assert_eq!(ob[0]["ask"], id.as_str());
    let env = envelope_of(&ob[0]);
    assert_eq!(env["question"], "What is the balance of :p1?");
    assert!(env["retry"].is_null(), "{env}");
    let sends = records(&f, "blind_send");
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0]["personal_values"], 0);
    assert_eq!(sends[0]["ask"], id.as_str());
    // blind_ask holds the question with its stand-in, never the name.
    let a = records(&f, "blind_ask");
    assert_eq!(a.len(), 1);
    let q = a[0]["question"].as_str().unwrap();
    assert!(q.starts_with("What is the balance of Customer_"), "{q}");
    assert!(!q.contains("Søren"), "{q}");
    assert!(a[0]["approved_method"].is_null());
    let r = records(&f, "blind_resolve");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["params"], json!([["entity:customers", 1]]));
    let p = records(&f, "blind_preview");
    assert_eq!(p.len(), 1);
    assert_eq!(p[0]["outcome"], "shown");
    assert_eq!(p[0]["fragments"], 0);
    // The preview text is never logged.
    assert!(!raw_dir(&f.audit).contains(want.as_str()));
}

#[tokio::test]
async fn show_sent_returns_the_exact_envelope() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (_, step) = ask_with(
        &f,
        json!({"question": Q_SOREN, "dataset": "crm", "lang": "en", "show_sent": true}),
    )
    .await;
    assert_eq!(step["kind"], "preview", "{step}");
    let ob = outbox(&f);
    let body: Value = serde_json::from_str(ob[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(step["envelope"], body["messages"][0]["content"]);
}

/// Plan 48 T4: `blind.outbox.show` gives the exact body by its sha256, to
/// the personal broker's own user, and in locked mode to root (or the
/// audit group) only.
#[tokio::test]
async fn outbox_show_is_for_auditors() {
    use saiife_ipc::msg::OP_BLIND_OUTBOX_SHOW;
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let _ = ask_q(&f, Q_SOREN).await;
    let ob = outbox(&f);
    let sha = ob[0]["sha256"].as_str().unwrap().to_string();
    let v = call(&f, OP_BLIND_OUTBOX_SHOW, json!({"sha256": sha}), vec![]).await;
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(v["entry"]["body"], ob[0]["body"]);
    assert_eq!(v["entry"]["sha256"], sha.as_str());
    assert_eq!(v["entry"]["dataset"], "crm");
    // The bare hex finds it too.
    let bare = sha.strip_prefix("sha256:").unwrap();
    let v = call(&f, OP_BLIND_OUTBOX_SHOW, json!({"sha256": bare}), vec![]).await;
    assert_eq!(v["entry"]["body"], ob[0]["body"], "{v}");
    let v = call_as(
        &f,
        OTHER,
        OP_BLIND_OUTBOX_SHOW,
        json!({"sha256": sha}),
        vec![],
    )
    .await;
    assert_eq!(
        err(&v),
        (
            "forbidden".into(),
            saiife_daemon::blind::ops::OUTBOX_NOT_AUDITOR.into()
        )
    );
    for (a, want) in [
        (json!({}), "sha256 is required"),
        (
            json!({"sha256": "ABC"}),
            "sha256 must be 64 lowercase hex digits",
        ),
        (
            json!({"sha256": "0".repeat(64)}),
            "no outbox entry has that sha256",
        ),
    ] {
        let v = call(&f, OP_BLIND_OUTBOX_SHOW, a, vec![]).await;
        assert_eq!(err(&v), ("bad_request".into(), want.into()));
    }
    // Locked: root reads it; a listed user does not.
    let t2 = scratch();
    let f = fx_mode(t2.path(), &[balance()], Mode::Locked, BOTH).await;
    let v = call_as(
        &f,
        OWN,
        OP_BLIND_ASK,
        json!({"question": Q_SOREN, "dataset": "crm", "lang": "en"}),
        vec![],
    )
    .await;
    assert!(v.get("error").is_none(), "{v}");
    let sha = outbox(&f)[0]["sha256"].as_str().unwrap().to_string();
    let v = call_as(
        &f,
        OWN,
        OP_BLIND_OUTBOX_SHOW,
        json!({"sha256": sha}),
        vec![],
    )
    .await;
    assert_eq!(err(&v).0, "forbidden", "{v}");
    let v = call_as(&f, 0, OP_BLIND_OUTBOX_SHOW, json!({"sha256": sha}), vec![]).await;
    assert!(v.get("error").is_none(), "{v}");
}

#[tokio::test]
async fn pick_then_preview() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, Q_ANNA).await;
    assert_eq!(step["kind"], "pick", "{step}");
    assert_eq!(step["word"], "customer");
    assert_eq!(step["written"], "Anna Berg");
    assert_eq!(step["too_many"], false);
    // R-C2: the display name and the city; never the key or the email.
    assert_eq!(
        step["candidates"],
        json!([{"n": 1, "label": "Anna Berg, Aarhus"}, {"n": 2, "label": "Anna Berg, Odense"}])
    );
    assert!(outbox(&f).is_empty(), "nothing is sent before the pick");
    let step = answer(&f, &id, json!({"pick": 2})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let text = step["text"].as_str().unwrap();
    assert_eq!(text, plan45_preview(&f, M_BAL, 3, "Anna Berg, Odense"));
    assert!(text.contains("Anna Berg, Odense"), "{text}");
    assert!(!text.contains("#3") && !text.contains('@'), "{text}");
    assert_eq!(outbox(&f).len(), 1);
    let r = records(&f, "blind_resolve");
    assert_eq!(r[0]["params"], json!([["entity:customers", 2]]));
}

#[tokio::test]
async fn did_you_mean_yes_and_no() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, Q_TYPO).await;
    assert_eq!(
        step,
        json!({"kind": "did_you_mean", "word": "customer", "written": "Søren Østergåd",
               "suggestions": [{"n": 1, "label": "Søren Østergård, København"}],
               "more": false})
    );
    let step = answer(&f, &id, json!({"did_you_mean": 1})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    // The user's own words name the customer (R-C2).
    assert_eq!(
        step["text"],
        plan45_preview(&f, M_BAL, 1, "Søren Østergåd, København").as_str()
    );
    assert_eq!(records(&f, "blind_resolve")[0]["did_you_mean"], 1);
    assert_eq!(records(&f, "blind_resolve")[0]["suggestions"], 1);
    // No: the name is unknown, so keeping it as text is the next question.
    let (id, step) = ask_q(&f, Q_TYPO).await;
    assert_eq!(step["kind"], "did_you_mean");
    let step = answer(&f, &id, json!({"did_you_mean": 0})).await;
    assert_eq!(step, json!({"kind": "keep_name", "name": "Søren Østergåd"}));
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn keep_name_false_refuses() {
    let t = scratch();
    let f = fx(t.path(), &[]).await;
    let (id, step) = ask_q(&f, Q_STRANGER).await;
    assert_eq!(step, json!({"kind": "keep_name", "name": "Zed Quorra"}));
    // Keeping it needs the touch (Task 3), never this op.
    let v = answer_as(&f, OWN, &id, json!({"keep_name": true})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    let step = answer(&f, &id, json!({"keep_name": false})).await;
    assert_refused(
        &step,
        "name_refused",
        "\"Zed Quorra\" is not in crm and was not sent; ask without it, or check the spelling",
    );
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    // The ask has ended.
    let v = answer_as(&f, OWN, &id, json!({"keep_name": false})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
}

#[tokio::test]
async fn no_match_refuses_without_sending() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, _) = ask_q(&f, Q_ANNA).await;
    // A pick past the list does not fit and leaves the ask as it was.
    let v = answer_as(&f, OWN, &id, json!({"pick": 3})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    let v = answer_as(&f, OWN, &id, json!({"did_you_mean": 1})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    // "None of these".
    let step = answer(&f, &id, json!({"pick": 0})).await;
    assert_refused(&step, "no_match", "no customer named \"Anna Berg\"");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    let r = records(&f, "blind_resolve");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["params"], json!([["entity:customers", 2]]));
}

#[tokio::test]
async fn period_year_step() {
    let t = scratch();
    let m = "SELECT SUM(i.amount) AS total FROM invoices i \
             WHERE i.issued >= :p1_from AND i.issued < :p1_to";
    let tpl = "The invoices of {param(p1)} total {money(total, NOK)}.";
    let f = fx(
        t.path(),
        &[reply(m, tpl, "sums the invoices of the period")],
    )
    .await;
    // Plan 49 R49-3: a year-less period asks for its year.
    let (id, step) = ask_q(&f, "What is the invoice total in Q3?").await;
    assert_eq!(step["kind"], "period_year", "{step}");
    assert_eq!(step["written"], "Q3", "{step}");
    assert_eq!(step["period"], "Q3", "{step}");
    let y = step["default_year"].as_u64().unwrap();
    assert!((2025..=2100).contains(&y), "{step}");
    assert!(outbox(&f).is_empty(), "nothing is sent before the year");
    // A year out of range or a wrong shape does not fit; the ask goes on.
    for a in [json!({"period_year": 999}), json!({"pick": 1})] {
        let v = answer_as(&f, OWN, &id, a.clone()).await;
        assert_eq!(err(&v).0, "bad_request", "{a}: {v}");
    }
    // Another year: bound, then the planner and the preview.
    let step = answer(&f, &id, json!({"period_year": 2024})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert!(step["text"].as_str().unwrap().contains("Q3 2024"), "{step}");
    assert_eq!(outbox(&f).len(), 1);
    // Declined: "no year given", nothing sent, the ask ends.
    let (id, step) = ask_q(&f, "What is the invoice total in Q3?").await;
    assert_eq!(step["kind"], "period_year", "{step}");
    let step = answer(&f, &id, json!({"period_year": null})).await;
    assert_refused(&step, "bad_literal", question::NO_YEAR);
    assert_eq!(outbox(&f).len(), 1);
    let v = answer_as(&f, OWN, &id, json!({"period_year": 2024})).await;
    assert_eq!(
        err(&v),
        ("bad_request".to_string(), ask::NO_SUCH_ASK.to_string()),
        "{v}"
    );
}

/// Three customers whose names are each one letter from `Mija Quistgaard`
/// (rows [`QUIST_ROWS`] of the fixture), so a "did you mean" offers three.
const QUIST: [&str; 3] = ["Mia", "Mika", "Mila"];
const QUIST_ROWS: usize = 60;
const Q_MIJA: &str = "What is the balance of Mija Quistgaard?";

fn mija_detector(f: &Fx) {
    f.ctx
        .blind
        .set_test_detector(Some(Arc::new(ListDetector::new(&[(
            "Mija Quistgaard",
            SpanLabel::Person,
        )]))));
}

#[tokio::test]
async fn three_suggestions_step() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    mija_detector(&f);
    let (id, step) = ask_q(&f, Q_MIJA).await;
    assert_eq!(step["kind"], "did_you_mean", "{step}");
    assert_eq!(step["word"], "customer");
    assert_eq!(step["written"], "Mija Quistgaard");
    assert_eq!(step["more"], false);
    // Labels as a pick list's: the display name and the city (never the
    // key or the email, an Identifier `show` column).
    let s = step["suggestions"].as_array().unwrap();
    assert_eq!(s.len(), 3, "{step}");
    for (i, (item, first)) in s.iter().zip(QUIST).enumerate() {
        assert_eq!(item["n"], i + 1, "{step}");
        let label = item["label"].as_str().unwrap();
        let head = format!("{first} Quistgaard, ");
        assert!(label.starts_with(&head), "{label}");
        assert!(!label.contains('@') && !label.contains('#'), "{label}");
    }
    assert!(outbox(&f).is_empty(), "nothing is sent before the pick");
    // The second one: bound, then the preview names it.
    let step = answer(&f, &id, json!({"did_you_mean": 2})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert!(
        step["text"].as_str().unwrap().contains("Quistgaard"),
        "{step}"
    );
    assert_eq!(outbox(&f).len(), 1);
    // `blind_resolve` holds counts, never a name.
    let r = records(&f, "blind_resolve");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["did_you_mean"], 1);
    assert_eq!(r[0]["suggestions"], 3);
    let logs = raw_dir(&f.audit);
    for n in ["Quistgaard", "Mija", "Mika", "Mila"] {
        assert!(!logs.contains(n), "{n} in the audit log");
    }
}

#[tokio::test]
async fn did_you_mean_out_of_range_is_misfit() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    mija_detector(&f);
    let (id, step) = ask_q(&f, Q_MIJA).await;
    assert_eq!(step["suggestions"].as_array().unwrap().len(), 3, "{step}");
    // Final review I2: 4 of 3 binds nothing (never "the first one").
    for a in [
        json!({"did_you_mean": 4}),
        json!({"did_you_mean": true}),
        json!({"pick": 1}),
    ] {
        let v = answer_as(&f, OWN, &id, a.clone()).await;
        assert_eq!(err(&v).0, "bad_request", "{a}: {v}");
    }
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    assert!(records(&f, "blind_resolve").is_empty());
    // The ask is still at its step: "none" goes on to keeping the name.
    let step = answer(&f, &id, json!({"did_you_mean": 0})).await;
    assert_eq!(
        step,
        json!({"kind": "keep_name", "name": "Mija Quistgaard"})
    );
    assert!(outbox(&f).is_empty());
}

/// Four customers one letter from `Mija Quistrup` (rows
/// [`QUISTRUP_ROWS`]), with their cities: R49-1 lists the first three by
/// name and sets `more` for the 4th, as close as the 3rd.
const QUISTRUP: [(&str, &str); 4] = [
    ("Mia", "Ribe"),
    ("Mika", "Skagen"),
    ("Mila", "Tønder"),
    ("Mira", "Ærøskøbing"),
];
const QUISTRUP_ROWS: usize = 64;

#[tokio::test]
async fn several_suggestions_with_more_step() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    f.ctx
        .blind
        .set_test_detector(Some(Arc::new(ListDetector::new(&[(
            "Mija Quistrup",
            SpanLabel::Person,
        )]))));
    let (id, step) = ask_q(&f, "What is the balance of Mija Quistrup?").await;
    assert_eq!(
        step,
        json!({"kind": "did_you_mean", "word": "customer", "written": "Mija Quistrup",
               "suggestions": [{"n": 1, "label": "Mia Quistrup, Ribe"},
                               {"n": 2, "label": "Mika Quistrup, Skagen"},
                               {"n": 3, "label": "Mila Quistrup, Tønder"}],
               "more": true})
    );
    assert!(outbox(&f).is_empty(), "nothing is sent before the pick");
    // The 4th (as close, not listed) cannot be picked by number.
    let v = answer_as(&f, OWN, &id, json!({"did_you_mean": 4})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_resolve").is_empty());
    // 3 binds the third only: the preview names her city, no other's.
    let step = answer(&f, &id, json!({"did_you_mean": 3})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let text = step["text"].as_str().unwrap();
    assert!(text.contains("Mija Quistrup, Tønder"), "{text}");
    for other in ["Ribe", "Skagen", "Ærøskøbing"] {
        assert!(!text.contains(other), "{other} in {text}");
    }
    assert_eq!(outbox(&f).len(), 1);
    let r = records(&f, "blind_resolve");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["did_you_mean"], 1);
    assert_eq!(r[0]["suggestions"], 3);
}

#[tokio::test]
async fn two_suggestions_step() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    // "Emia Jensen" is as close to two names (`Emil`, `Emma`): both are
    // offered (once a local refusal), and nothing is sent before an answer.
    f.ctx
        .blind
        .set_test_detector(Some(Arc::new(ListDetector::new(&[(
            "Emia Jensen",
            SpanLabel::Person,
        )]))));
    let (id, step) = ask_q(&f, "What is the balance of Emia Jensen?").await;
    assert_eq!(step["kind"], "did_you_mean", "{step}");
    assert_eq!(step["more"], false, "{step}");
    let labels: Vec<&str> = step["suggestions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels.len(), 2, "{step}");
    assert!(labels[0].starts_with("Emil Jensen, "), "{step}");
    assert!(labels[1].starts_with("Emma Jensen, "), "{step}");
    assert!(outbox(&f).is_empty());
    let step = answer(&f, &id, json!({"did_you_mean": 0})).await;
    assert_eq!(step["kind"], "keep_name", "{step}");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
}

const M_OVER_N: &str = "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > :p1";
const T_OVER_N: &str = "{int(n)} invoices are over {param(p1)}.";
const Q_OVER: &str = "How many invoices are over 10.000?";

fn over() -> String {
    reply(M_OVER_N, T_OVER_N, "counts the invoices over the amount")
}

/// `q` asked with no `lang` (so no locale decides `10.000`), as `uid`.
async fn ask_nolang_as(f: &Fx, uid: u32, q: &str) -> (String, Value) {
    let v = call_as(
        f,
        uid,
        OP_BLIND_ASK,
        json!({"question": q, "dataset": "crm"}),
        vec![],
    )
    .await;
    assert!(v.get("error").is_none(), "{v}");
    (v["ask"].as_str().unwrap().to_string(), v["step"].clone())
}

async fn answer_ok_as(f: &Fx, uid: u32, id: &str, a: Value) -> Value {
    let v = answer_as(f, uid, id, a).await;
    assert!(v.get("error").is_none(), "{v}");
    v["step"].clone()
}

fn prefs_path(f: &Fx, uid: u32) -> PathBuf {
    f.ctx.blind.root.join(format!("prefs/{uid}.json"))
}

#[tokio::test]
async fn reading_remembered() {
    let t = scratch();
    let f = fx_mode(t.path(), &[over(), over(), over()], Mode::Locked, BOTH).await;
    // R49-5: no lang, no locale: `10.000` is asked, grouping first.
    let (id, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(
        step,
        json!({"kind": "number_reading", "written": "10.000",
               "readings": ["10,000", "10"]})
    );
    assert!(outbox(&f).is_empty());
    for a in [json!({"number_reading": 3}), json!({"scale_reading": 1})] {
        let v = answer_as(&f, OWN, &id, a.clone()).await;
        assert_eq!(err(&v).0, "bad_request", "{a}: {v}");
    }
    let step = answer_ok_as(&f, OWN, &id, json!({"number_reading": 1, "remember": true})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert!(step["text"].as_str().unwrap().contains("10,000"), "{step}");
    // Remembered for this uid and dataset: `.` groups, so `da`.
    let p = prefs_path(&f, OWN);
    let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir = std::fs::metadata(p.parent().unwrap()).unwrap();
    assert_eq!(dir.permissions().mode() & 0o777, 0o700);
    let saved: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    assert_eq!(saved, json!({"crm": "da"}));
    // The next ask of this uid reads `10.000` with it: no prompt.
    let (_, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "preview", "{step}");
    // Another uid has no such preference: asked.
    let (_, step) = ask_nolang_as(&f, OTHER, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    assert!(!prefs_path(&f, OTHER).exists());
}

#[tokio::test]
async fn reading_remembered_decides_the_second_number() {
    let t = scratch();
    let m = "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > :p1 AND i.amount < :p2";
    let tpl = "{int(n)} invoices are between {param(p1)} and {param(p2)}.";
    let f = fx(t.path(), &[reply(m, tpl, "counts")]).await;
    // Two ambiguous numbers with different separators: the first answer,
    // remembered, decides the second (`da`: `1,500` is 1.5).
    let q = "How many invoices are between 10.000 and 1,500?";
    let (id, step) = ask_nolang_as(&f, OWN, q).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    assert_eq!(step["written"], "10.000", "{step}");
    let step = answer(&f, &id, json!({"number_reading": 1, "remember": true})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let text = step["text"].as_str().unwrap();
    assert!(text.contains("10,000") && text.contains("1.5"), "{text}");
    // Without remember (and the preference gone) the second is asked.
    let v = call(
        &f,
        OP_BLIND_PREFS_SET,
        json!({"dataset": "crm", "number_locale": null}),
        vec![],
    )
    .await;
    assert!(v.get("error").is_none(), "{v}");
    let (id, _) = ask_nolang_as(&f, OWN, q).await;
    let step = answer(&f, &id, json!({"number_reading": 1})).await;
    assert_eq!(
        step,
        json!({"kind": "number_reading", "written": "1,500", "readings": ["1,500", "1.5"]})
    );
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn prefs_other_uid_isolated() {
    let t = scratch();
    let f = fx_mode(t.path(), &[], Mode::Locked, BOTH).await;
    let set = |uid: u32, l: Value| {
        call_as(
            &f,
            uid,
            OP_BLIND_PREFS_SET,
            json!({"dataset": "crm", "number_locale": l}),
            vec![],
        )
    };
    let v = set(OWN, json!("en")).await;
    assert!(v.get("error").is_none(), "{v}");
    let v = set(OTHER, json!("da")).await;
    assert!(v.get("error").is_none(), "{v}");
    let read = |uid: u32| -> Value {
        serde_json::from_slice(&std::fs::read(prefs_path(&f, uid)).unwrap()).unwrap()
    };
    assert_eq!(read(OWN), json!({"crm": "en"}));
    assert_eq!(read(OTHER), json!({"crm": "da"}));
    // Unset touches only the caller's own file.
    let v = set(OTHER, Value::Null).await;
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(read(OWN), json!({"crm": "en"}));
    assert_eq!(read(OTHER), json!({}));
    // Each uid's ask reads its own: `en` reads `10.000` as ten; the other
    // is asked.
    let (_, step) = ask_nolang_as(&f, OTHER, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    // Bad shapes, an unknown dataset, no role.
    for (uid, a, code) in [
        (
            OWN,
            json!({"dataset": "crm", "number_locale": "de"}),
            "bad_request",
        ),
        (OWN, json!({"dataset": "crm"}), "bad_request"),
        (
            OWN,
            json!({"dataset": "nope", "number_locale": "da"}),
            "bad_request",
        ),
        (OWN, json!({"number_locale": "da"}), "bad_request"),
    ] {
        let v = call_as(&f, uid, OP_BLIND_PREFS_SET, a.clone(), vec![]).await;
        assert_eq!(err(&v).0, code, "{a}: {v}");
    }
    set_policy(&f, &policy_text(true, ME_ONLY));
    let v = set(OTHER, json!("en")).await;
    assert_eq!(err(&v).0, "forbidden", "{v}");
    assert_eq!(read(OTHER), json!({}));
}

#[tokio::test]
async fn prefs_file_mode_0600() {
    let t = scratch();
    let f = fx(t.path(), &[]).await;
    let v = call(
        &f,
        OP_BLIND_PREFS_SET,
        json!({"dataset": "crm", "number_locale": "en"}),
        vec![],
    )
    .await;
    assert!(v.get("error").is_none(), "{v}");
    let p = prefs_path(&f, OWN);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&p), 0o600);
    assert_eq!(mode(p.parent().unwrap()), 0o700);
    // A file the daemon did not write (group-readable) is no preference:
    // the user is asked, never a guessed locale.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (_, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    // A link where the file should be is not followed.
    std::fs::remove_file(&p).unwrap();
    let elsewhere = t.path().join("elsewhere.json");
    std::fs::write(&elsewhere, b"{\"crm\": \"en\"}").unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
    let (_, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    // Damaged: no preference; a set replaces it.
    std::fs::remove_file(&p).unwrap();
    std::fs::write(&p, b"not json").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (_, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    let v = call(
        &f,
        OP_BLIND_PREFS_SET,
        json!({"dataset": "crm", "number_locale": "da"}),
        vec![],
    )
    .await;
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(std::fs::read(&p).unwrap(), br#"{"crm":"da"}"#);
    assert_eq!(std::fs::read(&elsewhere).unwrap(), br#"{"crm": "en"}"#);
    // T9b review M2: a FIFO (0600, the daemon's own) does not block the
    // ask: it is no preference, at once. A writer opens it after 4 s, so a
    // blocking open would end then (and this test would fail on the time).
    std::fs::remove_file(&p).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &p,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let fifo = p.clone();
    std::thread::spawn(move || {
        use std::os::unix::fs::OpenOptionsExt;
        std::thread::sleep(Duration::from_secs(4));
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(&fifo);
    });
    let t0 = std::time::Instant::now();
    let (_, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "the prefs FIFO blocked the ask for {:?}",
        t0.elapsed()
    );
}

#[tokio::test]
async fn reading_remember_write_failure_still_binds() {
    let t = scratch();
    let f = fx(t.path(), &[over(), over()]).await;
    // T9b review M6: a regular file where the prefs dir goes; the store
    // fails, the user's explicit reading still binds (ruling 2).
    let dir = f.ctx.blind.root.join("prefs");
    std::fs::write(&dir, b"not a dir").unwrap();
    let (id, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    let step = answer(&f, &id, json!({"number_reading": 1, "remember": true})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert!(step["text"].as_str().unwrap().contains("10,000"), "{step}");
    assert_eq!(outbox(&f).len(), 1);
    // Nothing was stored: the file is as it was, the next ask is asked.
    assert_eq!(std::fs::read(&dir).unwrap(), b"not a dir");
    let (_, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    // No locale or reading in a record.
    let logs = raw_dir(&f.audit);
    for leak in ["number_locale", "\"crm\":\"da\"", "remember"] {
        assert!(!logs.contains(leak), "{leak} in the audit log");
    }
}

#[tokio::test]
async fn scale_reading_step() {
    let t = scratch();
    let m = "SELECT COUNT(*) AS n FROM invoices i WHERE i.amount > :p1 AND i.amount < :p2";
    let tpl = "{int(n)} invoices are between {param(p1)} and {param(p2)}.";
    let f = fx(t.path(), &[reply(m, tpl, "counts")]).await;
    let q = "How many invoices are between 1 and 2 million?";
    let (id, step) = ask_q(&f, q).await;
    assert_eq!(
        step,
        json!({"kind": "scale_reading", "written": "1 and 2 million",
               "readings": [["1,000,000", "2,000,000"], ["1", "2,000,000"]]})
    );
    assert!(outbox(&f).is_empty());
    let v = answer_as(&f, OWN, &id, json!({"scale_reading": 3})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    let step = answer(&f, &id, json!({"scale_reading": 2})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let text = step["text"].as_str().unwrap();
    assert!(text.contains("2,000,000"), "{text}");
    // Neither: refused, nothing sent; nothing is remembered.
    let (id, _) = ask_q(&f, q).await;
    let step = answer(&f, &id, json!({"scale_reading": 0})).await;
    assert_refused(&step, "bad_literal", question::ONE_SCALE_TWO_NUMBERS);
    assert_eq!(outbox(&f).len(), 1);
    assert!(!prefs_path(&f, OWN).exists());
}

#[tokio::test]
async fn row_order_step() {
    let t = scratch();
    let m = "SELECT i.amount AS amount FROM invoices i JOIN customers c \
             ON c.id = i.customer_id WHERE c.id = :p2 ORDER BY i.amount DESC LIMIT :p1";
    let tpl = "{list(amount)}";
    let f = fx(t.path(), &[reply(m, tpl, "lists the invoices")]).await;
    let q = "Show the first 3 invoices of Søren Østergård.";
    let (id, step) = ask_q(&f, q).await;
    assert_eq!(step["kind"], "row_order", "{step}");
    assert_eq!(step["written"], "the first 3", "{step}");
    let choices = step["choices"].as_array().unwrap().clone();
    assert!(!choices.is_empty(), "{step}");
    for (i, c) in choices.iter().enumerate() {
        assert_eq!(c["n"], i + 1, "{step}");
        assert!(c["label"].as_str().is_some_and(|l| !l.is_empty()), "{step}");
    }
    assert!(outbox(&f).is_empty());
    let past = choices.len() + 1;
    let v = answer_as(&f, OWN, &id, json!({ "row_order": past })).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    // A choice binds: the question is read again with it.
    let n = choices
        .iter()
        .position(|c| c["label"] == "amount")
        .map_or(1, |i| i + 1);
    let step = answer(&f, &id, json!({ "row_order": n })).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert_eq!(outbox(&f).len(), 1);
    // 0 refuses with the missing order, nothing sent.
    let (id, step) = ask_q(&f, q).await;
    assert_eq!(step["kind"], "row_order", "{step}");
    let step = answer(&f, &id, json!({"row_order": 0})).await;
    assert_refused(&step, "bad_literal", question::ROW_ORDER_MISSING);
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn dataset_number_locale_reads_the_literal() {
    let t = scratch();
    let f = fx_mode(
        t.path(),
        &[balance()],
        Mode::Personal,
        "number_locale = \"da\"\n",
    )
    .await;
    // With `da` the dot is a thousands separator: not ambiguous.
    let (_, step) = ask_with(
        &f,
        json!({"question": "How many invoices over 10.000?", "dataset": "crm"}),
    )
    .await;
    assert_ne!(
        step["reason"],
        saiife_shield::lang::AMBIGUOUS_NUMBER,
        "{step}"
    );
    assert_ne!(
        step["reason"],
        saiife_shield::question::ONE_SCALE_TWO_NUMBERS,
        "{step}"
    );
    assert_ne!(step["code"], "bad_literal", "{step}");
}

#[tokio::test]
async fn invalid_method_retried_then_refused() {
    let t = scratch();
    let bad = reply(
        "SELECT SUM(i.nope) AS s FROM invoices i JOIN customers c ON c.id = i.customer_id \
         WHERE c.id = :p1",
        "{money(s)}",
        "x",
    );
    let f = fx(t.path(), &vec![bad; 5]).await;
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_refused(
        &step,
        "invalid_method",
        "the planner's method was not valid after 4 tries (unknown_column)",
    );
    let ob = outbox(&f);
    assert_eq!(ob.len(), 4, "the first try plus 3 retries, one entry each");
    assert_eq!(records(&f, "blind_send").len(), 4);
    let hash = saiife_shield::envelope::method_sha256(
        "SELECT SUM(i.nope) AS s FROM invoices i JOIN customers c ON c.id = i.customer_id \
         WHERE c.id = :p1",
    );
    assert!(envelope_of(&ob[0])["retry"].is_null());
    for e in &ob[1..] {
        // R-C11: the hash and the class, never the method; a name the
        // schema does not have is not sent.
        assert_eq!(
            envelope_of(e)["retry"],
            json!({"error_class": "unknown_column", "previous_method_sha256": hash})
        );
        assert!(!e["body"].as_str().unwrap().contains("nope"));
    }
}

#[tokio::test]
async fn identifier_output_ends_with_its_code() {
    let t = scratch();
    // Plan 49 R49-6: a plain identifier column is masked now; a part of
    // one is still refused, strict and masked.
    let bad = reply(
        "SELECT substr(c.email, 1, 3) AS email FROM customers c WHERE c.id = :p1",
        "{list(email)}",
        "x",
    );
    let f = fx(t.path(), &vec![bad; 4]).await;
    let (_, step) = ask_q(&f, Q_SOREN).await;
    // R-C5: the hook a later reveal keys on.
    assert_refused(&step, "identifier_output", IDENTIFIER_OUTPUT_REASON);
    let ob = outbox(&f);
    assert_eq!(ob.len(), 4);
    assert_eq!(
        envelope_of(&ob[3])["retry"]["error_class"],
        "identifier_output"
    );
}

#[tokio::test]
async fn retry_then_preview() {
    let t = scratch();
    let bad = reply(
        "SELECT SUM(i.amount) AS owed FROM invoices i",
        "{money(owed)}",
        "x",
    );
    let f = fx(t.path(), &[bad, balance()]).await;
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let ob = outbox(&f);
    assert_eq!(ob.len(), 2);
    // An unused customer is param_misuse (ruling F-f), retried.
    assert_eq!(envelope_of(&ob[1])["retry"]["error_class"], "param_misuse");
}

#[tokio::test]
async fn reuse_needs_same_template_and_types() {
    let t = scratch();
    let f = fx(t.path(), &[reply(M_OVER, T_OVER, "counts")]).await;
    let id_bal = approved(&f, Q_ANNA, M_BAL, T_BAL, MethodStatus::Active);
    // A currency makes the threshold an amount; a plain number is an
    // integer (plan 44: a grouped `10 000` reads as an amount too).
    let q_kr = "How many invoices does Søren Østergård have over 500 kroner?";
    let q_int = "How many invoices does Søren Østergård have over 500?";
    let (k1, t1) = template_key(&draft_of(&f, q_kr));
    let (k2, t2) = template_key(&draft_of(&f, q_int));
    assert_eq!(k1, k2, "the same words");
    assert_eq!((t1[1].as_str(), t2[1].as_str()), ("amount", "integer"));
    let id_over = approved(&f, q_kr, M_OVER, T_OVER, MethodStatus::Active);
    // Anna's balance: the approved method, after the pick; no cloud call.
    let (id, step) = ask_q(&f, Q_ANNA).await;
    assert_eq!(step["kind"], "pick");
    let step = answer(&f, &id, json!({"pick": 1})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert_eq!(step["approved"], id_bal.as_str());
    assert_eq!(
        step["text"],
        plan45_preview(&f, M_BAL, 2, "Anna Berg, Aarhus").as_str()
    );
    assert!(step.get("planner_says").is_none(), "{step}");
    assert_eq!(
        step["sent"],
        json!({"tables": 0, "synthetic_rows": 0, "params": 0, "personal_values": 0})
    );
    assert!(outbox(&f).is_empty());
    assert_eq!(
        records(&f, "blind_ask")[0]["approved_method"],
        id_bal.as_str()
    );
    // The amount threshold: reused.
    let (_, step) = ask_q(&f, q_kr).await;
    assert_eq!(step["approved"], id_over.as_str(), "{step}");
    assert!(outbox(&f).is_empty());
    // The same words with an integer: another parameter type, the planner.
    let (_, step) = ask_q(&f, q_int).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert!(step.get("approved").is_none(), "{step}");
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn suspended_method_not_reused() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    approved(
        &f,
        Q_SOREN,
        M_BAL,
        T_BAL,
        MethodStatus::Suspended {
            reason: "unknown_column amount".into(),
        },
    );
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
    assert!(step.get("approved").is_none(), "{step}");
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn refreshing_answer() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (reached, release) = f.ctx.blind.test_hold_at(Phase::Index);
    let v = call(
        &f,
        OP_BLIND_DATA_REFRESH,
        json!({"dataset": "crm"}),
        vec![fd_of(&f.sqlite)],
    )
    .await;
    assert_eq!(v["started"], true, "{v}");
    tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(120)).unwrap())
        .await
        .unwrap();
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "refreshing", "{step}");
    assert!(
        step["text"]
            .as_str()
            .unwrap()
            .starts_with("crm is refreshing (index, "),
        "{step}"
    );
    assert!(outbox(&f).is_empty());
    release.send(()).unwrap();
    f.ctx.blind.test_wait_builds().await;
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
}

/// m3 (plan 48 final review): a dataset still opening at start is the
/// refreshing step (exit 5 in the CLI), with the opening text.
#[tokio::test]
async fn opening_answer() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let live = f.ctx.blind.state(&crm());
    f.ctx.blind.test_set_state(&crm(), DatasetState::Opening);
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(
        step,
        json!({"kind": "refreshing", "text": saiife_daemon::blind::OPENING})
    );
    assert!(outbox(&f).is_empty());
    f.ctx.blind.test_set_state(&crm(), live);
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
}

/// Plan 48 C2: an ask keeps the build it began on; a refresh that starts
/// meanwhile does not stop its later steps.
#[tokio::test]
async fn ask_keeps_its_build_during_a_refresh() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, Q_ANNA).await;
    assert_eq!(step["kind"], "pick");
    let (reached, release) = f.ctx.blind.test_hold_at(Phase::Index);
    let v = call(
        &f,
        OP_BLIND_DATA_REFRESH,
        json!({"dataset": "crm"}),
        vec![fd_of(&f.sqlite)],
    )
    .await;
    assert_eq!(v["started"], true, "{v}");
    tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(120)).unwrap())
        .await
        .unwrap();
    assert!(
        f.ctx.blind.live(&crm()).is_err(),
        "the dataset is refreshing"
    );
    let step = answer(&f, &id, json!({"pick": 1})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    release.send(()).unwrap();
    f.ctx.blind.test_wait_builds().await;
}

/// R48-1: at most 4 open asks per uid; an ended one frees its slot.
#[tokio::test]
async fn open_asks_are_limited() {
    let t = scratch();
    let f = fx(t.path(), &[]).await;
    let mut ids = Vec::new();
    for _ in 0..ask::MAX_OPEN_PER_UID {
        ids.push(ask_q(&f, Q_ANNA).await.0);
    }
    let v = call(
        &f,
        OP_BLIND_ASK,
        json!({"question": Q_ANNA, "dataset": "crm"}),
        vec![],
    )
    .await;
    assert_eq!(err(&v).0, "busy", "{v}");
    let step = answer(&f, &ids[0], json!({"pick": 0})).await;
    assert_eq!(step["kind"], "refused");
    let (_, step) = ask_q(&f, Q_ANNA).await;
    assert_eq!(step["kind"], "pick");
}

#[tokio::test]
async fn needs_judgment_says_so() {
    let t = scratch();
    let judge =
        json!({"method": "", "template": "", "intent": "x", "needs_judgment": true}).to_string();
    let f = fx(t.path(), &[judge]).await;
    let (_, step) = ask_with(
        &f,
        json!({"question": Q_SOREN, "dataset": "crm", "lang": "en", "judgment": true}),
    )
    .await;
    assert_refused(&step, "needs_judgment", ask::JUDGMENT);
    assert!(outbox(&f).is_empty());
    // The planner says so: the same answer, never a silent switch.
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_refused(&step, "needs_judgment", ask::JUDGMENT);
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn planner_says_drops_numbers() {
    let t = scratch();
    let f = fx(
        t.path(),
        &[
            reply(M_BAL, T_BAL, "sums 3 kinds of invoices"),
            reply(M_BAL, T_BAL, "sums two kinds of invoices"),
            reply(M_BAL, T_BAL, "sums the open invoices"),
        ],
    )
    .await;
    for want in [None, None, Some("sums the open invoices")] {
        let (_, step) = ask_q(&f, Q_SOREN).await;
        assert_eq!(step["kind"], "preview", "{step}");
        assert_eq!(
            step.get("planner_says").and_then(Value::as_str),
            want,
            "{step}"
        );
    }
}

#[tokio::test]
async fn candidates_never_logged() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, Q_ANNA).await;
    assert_eq!(step["kind"], "pick");
    let step = answer(&f, &id, json!({"pick": 1})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let logs = raw_dir(&f.audit);
    let ob = raw_dir(&f.ctx.blind.root.join("outbox"));
    assert!(
        logs.contains("blind_resolve") && ob.contains("blind"),
        "nothing was written"
    );
    // (The envelope's synthetic emails are `synthetic<n>@example.invalid`.)
    for value in ["Anna", "Berg", "Aarhus", "Odense", "anna.berg"] {
        assert!(!logs.contains(value), "{value} in the audit log");
        assert!(!ob.contains(value), "{value} in the outbox");
    }
}

#[tokio::test]
async fn ask_belongs_to_uid() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, _) = ask_q(&f, Q_ANNA).await;
    let v = answer_as(&f, OTHER, &id, json!({"pick": 1})).await;
    assert_eq!(err(&v).0, "forbidden", "{v}");
    // Another uid may not ask in personal mode either.
    let v = call_as(
        &f,
        OTHER,
        OP_BLIND_ASK,
        json!({"question": Q_ANNA, "dataset": "crm"}),
        vec![],
    )
    .await;
    assert_eq!(err(&v).0, "forbidden", "{v}");
    // The owner's ask goes on.
    let step = answer(&f, &id, json!({"pick": 1})).await;
    assert_eq!(step["kind"], "preview", "{step}");
}

// ---- R-C12: the role is checked again at every step ----

const BOTH: &str = "users = [\"me\", \"you\"]\napprovers = [\"me\"]\n";
const ME_ONLY: &str = "users = [\"me\"]\napprovers = [\"me\"]\n";

#[tokio::test]
async fn role_lost_ends_the_ask() {
    let t = scratch();
    let f = fx_mode(t.path(), &[balance()], Mode::Locked, BOTH).await;
    let v = call_as(
        &f,
        OTHER,
        OP_BLIND_ASK,
        json!({"question": Q_ANNA, "dataset": "crm", "lang": "en"}),
        vec![],
    )
    .await;
    assert!(v.get("error").is_none(), "{v}");
    let id = v["ask"].as_str().unwrap().to_string();
    // The role is withdrawn (the policy changes under the ask).
    set_policy(&f, &policy_text(true, ME_ONLY));
    let v = answer_as(&f, OTHER, &id, json!({"pick": 1})).await;
    assert_eq!(
        err(&v),
        ("forbidden".to_string(), ask::ROLE_LOST.to_string())
    );
    // The ask is gone, and the end is recorded; nothing was sent.
    let v = answer_as(&f, OTHER, &id, json!({"pick": 1})).await;
    assert_eq!(
        err(&v),
        ("bad_request".to_string(), ask::NO_SUCH_ASK.to_string())
    );
    let r = records(&f, "blind_check_refused");
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0]["ask"], id.as_str());
    assert_eq!(r[0]["reason"], "role_lost");
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn reload_drops_the_asks_of_a_lost_role() {
    let t = scratch();
    let f = fx_mode(t.path(), &[balance()], Mode::Locked, BOTH).await;
    let ask_as = |uid| {
        call_as(
            &f,
            uid,
            OP_BLIND_ASK,
            json!({"question": Q_ANNA, "dataset": "crm", "lang": "en"}),
            vec![],
        )
    };
    let yours = ask_as(OTHER).await["ask"].as_str().unwrap().to_string();
    let mine = ask_as(OWN).await["ask"].as_str().unwrap().to_string();
    // The reload hook (start::reload runs it after the new policy is in).
    set_policy(&f, &policy_text(true, ME_ONLY));
    ask::policy_reloaded(&f.ctx).await;
    let gone = f
        .ctx
        .blind
        .asks
        .lock()
        .unwrap()
        .peek(&yours, OTHER, |_| ())
        .unwrap_err();
    assert_eq!(gone.text, ask::NO_SUCH_ASK);
    assert_eq!(records(&f, "blind_check_refused").len(), 1);
    // An unchanged role goes on.
    let step = answer(&f, &mine, json!({"pick": 1})).await;
    assert_eq!(step["kind"], "preview", "{step}");
}

#[tokio::test]
async fn dataset_left_policy_ends_the_ask() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, _) = ask_q(&f, Q_ANNA).await;
    let (keep, _) = ask_q(&f, Q_ANNA).await;
    // The same policy again: nothing changes.
    set_policy(&f, &policy_text(true, ""));
    ask::policy_reloaded(&f.ctx).await;
    assert_eq!(
        answer(&f, &keep, json!({"pick": 1})).await["kind"],
        "preview"
    );
    // The dataset leaves policy.
    set_policy(&f, &ner_section_only());
    let v = answer_as(&f, OWN, &id, json!({"pick": 1})).await;
    assert_eq!(
        err(&v),
        ("forbidden".to_string(), ask::DATASET_GONE.to_string())
    );
    let v = answer_as(&f, OWN, &id, json!({"pick": 1})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    assert_eq!(
        records(&f, "blind_check_refused")[0]["reason"],
        "dataset_not_in_policy"
    );
}

fn ner_section_only() -> String {
    format!("version = 2\n\n{}", ner_section())
}

#[tokio::test]
async fn asks_expire() {
    let t = scratch();
    let f = fx(t.path(), &[]).await;
    let (id, _) = ask_q(&f, Q_ANNA).await;
    f.ctx
        .blind
        .asks
        .lock()
        .unwrap()
        .test_backdate(Duration::from_secs(11 * 60));
    let v = answer_as(&f, OWN, &id, json!({"pick": 1})).await;
    assert_eq!(
        err(&v),
        ("bad_request".to_string(), ask::NO_SUCH_ASK.to_string())
    );
    let v = answer_as(&f, OWN, "00ff", json!({"pick": 1})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
}

#[tokio::test]
async fn ner_must_be_pinned_and_ready() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    set_policy(&f, &policy_text(false, ""));
    let v = call(
        &f,
        OP_BLIND_ASK,
        json!({"question": Q_SOREN, "dataset": "crm"}),
        vec![],
    )
    .await;
    assert_eq!(
        err(&v),
        ("unavailable".to_string(), ask::NER_NOT_PINNED.to_string())
    );
    set_policy(&f, &policy_text(true, ""));
    f.ctx.blind.set_test_detector(None);
    let v = call(
        &f,
        OP_BLIND_ASK,
        json!({"question": Q_SOREN, "dataset": "crm"}),
        vec![],
    )
    .await;
    assert_eq!(
        err(&v),
        ("unavailable".to_string(), ask::NER_NOT_READY.to_string())
    );
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn ask_args_are_checked() {
    let t = scratch();
    let f = fx(t.path(), &[]).await;
    for (args, code) in [
        (json!({"dataset": "crm"}), "bad_request"),
        (json!({"question": "  ", "dataset": "crm"}), "bad_request"),
        (
            json!({"question": "x".repeat(2001), "dataset": "crm"}),
            "bad_request",
        ),
        (
            json!({"question": Q_SOREN, "dataset": "crm", "lang": "de"}),
            "bad_request",
        ),
        (
            json!({"question": Q_SOREN, "dataset": "crm", "limit": 101}),
            "bad_request",
        ),
        (
            json!({"question": Q_SOREN, "dataset": "crm", "limit": 0}),
            "bad_request",
        ),
        (
            json!({"question": Q_SOREN, "dataset": "nope"}),
            "bad_request",
        ),
        (
            json!({"question": Q_SOREN, "dataset": "Not A Name"}),
            "bad_request",
        ),
    ] {
        let v = call(&f, OP_BLIND_ASK, args.clone(), vec![]).await;
        assert_eq!(err(&v).0, code, "{args} -> {v}");
    }
    // The only dataset is the default.
    let (_, step) = ask_with(&f, json!({"question": Q_STRANGER})).await;
    assert_eq!(step["kind"], "keep_name");
}

// ------------------------------------------------------ plan 48 Task 2 ----
// Run, fill, check and answer (R48-3, R48-4, R48-2b, R-C3, R-C5, R-C12).
// The calculator is the debug `saiife` of this target dir (`cargo build -p
// saiife` first) through `SAIIFE_TEST_BLIND_CALC`; a kernel without
// Landlock skips the tests that run a method.

/// The spec's example (§5.2): Anna's open invoices against her limit.
const M_SPEC: &str = "SELECT SUM(i.amount) AS owed, COUNT(*) AS n, \
    c.credit_limit AS credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";
const T_SPEC: &str = "{param(p1)} owes {money(owed)} across {int(n)} open invoices. \
    That is {cmp(owed, credit_limit)} her limit of {money(credit_limit)}.";
const ANSWER_SPEC: &str = "Anna Berg owes 18,420.00 across 3 open invoices. \
    That is above her limit of 15,000.00.";

/// The calculator seam, the same for every test (set once).
fn calc_seam() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::env::set_var(saiife_daemon::blind::calc::CALC_SEAM, bins::saiife());
    });
}

/// No Landlock: the method cannot run here, so the test is skipped.
fn no_calc(name: &str) -> bool {
    let none = saiife_system::sandbox::landlock_abi() == 0;
    if none {
        eprintln!("{name}: skipped: this kernel has no Landlock");
    }
    none
}

/// `q`, then pick `n`: (ask id, the preview step).
async fn picked(f: &Fx, q: &str, n: usize) -> (String, Value) {
    let (id, step) = ask_q(f, q).await;
    assert_eq!(step["kind"], "pick", "{step}");
    let step = answer(f, &id, json!({ "pick": n })).await;
    assert_eq!(step["kind"], "preview", "{step}");
    (id, step)
}

fn run_line(preview: &Value, lang: Lang) -> String {
    saiife_shield::answer::method_line(preview["text"].as_str().unwrap(), lang)
}

fn outcomes(f: &Fx) -> Vec<String> {
    records(f, "blind_preview")
        .iter()
        .map(|r| r["outcome"].as_str().unwrap().to_string())
        .collect()
}

fn sha_hex(s: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The dataset's index key: the audit MACs' key.
fn index_key(f: &Fx) -> saiife_shield::index::IndexKey {
    saiife_daemon::blind::keys::load(&f.ctx, &crm())
        .unwrap()
        .index_key()
}

fn is_answered(f: &Fx, id: &str) -> Result<bool, String> {
    f.ctx
        .blind
        .asks
        .lock()
        .unwrap()
        .peek(id, OWN, |s| {
            matches!(s.phase, ask::AskPhase::Answered { .. })
        })
        .map_err(|r| r.text)
}

/// A refusal after the run (R48-4): the head, the reason, the method line;
/// its `blind_check_refused` names the code, never the text.
fn assert_refused_after_run(f: &Fx, step: &Value, code: &str, reason: &str, preview: &Value) {
    assert_refused(step, code, reason);
    assert_eq!(step["head"], ask::head_no_answer(Lang::En), "{step}");
    assert_eq!(step["method_line"], run_line(preview, Lang::En).as_str());
    let r = records(f, "blind_check_refused");
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0]["reason"], code);
}

#[tokio::test]
async fn answer_spec_example() {
    let t = scratch();
    let f = fx(t.path(), &[reply(M_SPEC, T_SPEC, "sums the open invoices")]).await;
    if no_calc("answer_spec_example") {
        return;
    }
    let (id, preview) = picked(&f, Q_ANNA, 1).await;
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    // R-C3: the user's words, never the key.
    assert_eq!(step["text"], ANSWER_SPEC);
    let line = step["method_line"].as_str().unwrap();
    assert_eq!(line, run_line(&preview, Lang::En));
    assert!(line.starts_with("── method: summed all invoices"), "{line}");
    assert!(!line.contains("I'm") && !line.contains("#2"), "{line}");
    assert_eq!(
        step["footer"],
        "── exact · new method · 0 personal values sent · 3/3 numbers checked · calculator not in a box (weaker)"
    );
    assert_eq!(step["checked"], json!({"numbers": 3, "from_calc": 3}));
    assert!(step.get("cap_note").is_none(), "{step}");
    assert_eq!(outcomes(&f), ["shown", "accepted"]);
    // The answer is never logged; its keyed MAC is (coordinator finding
    // T2), and so is the preview's (review I2): no bare sha256 of either.
    let runs = records(&f, "blind_run");
    assert_eq!(runs.len(), 1);
    let k = index_key(&f);
    let mac = saiife_daemon::blind::audit::answer_mac(&k, ANSWER_SPEC);
    assert_eq!(runs[0]["answer_mac"], mac.as_str());
    assert!(runs[0].get("answer_sha256").is_none(), "{:?}", runs[0]);
    let text = preview["text"].as_str().unwrap();
    let pmac = saiife_daemon::blind::audit::preview_mac(&k, text);
    for r in records(&f, "blind_preview") {
        assert_eq!(r["preview_mac"], pmac.as_str(), "{r}");
        assert!(r.get("sha256").is_none(), "{r}");
    }
    let logs = raw_dir(&f.audit);
    assert!(!logs.contains("18,420.00") && !logs.contains("Anna"));
    assert!(!logs.contains(&sha_hex(ANSWER_SPEC)), "a bare answer hash");
    assert!(!logs.contains(&sha_hex(text)), "a bare preview hash");
    assert!(records(&f, "blind_check_refused").is_empty());
    // Kept for `methods approve` (R48-1); another run does not fit.
    assert_eq!(is_answered(&f, &id), Ok(true));
    let v = answer_as(&f, OWN, &id, json!({"run": true})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
    assert_eq!(records(&f, "blind_run").len(), 1);
}

/// R-C3: a template that prints the key (here as fixed text) is refused
/// by the checker; the key never reaches the user.
#[tokio::test]
async fn key_in_template_refused_by_checker() {
    let t = scratch();
    let tpl = "{param(p1)} is customer 2 and owes {money(owed)} across {int(n)} \
               open invoices.";
    // M_BAL: every output is printed (red-team F-3), so the template
    // reaches the run and the checker.
    let f = fx(t.path(), &[reply(M_BAL, tpl, "x")]).await;
    if no_calc("key_in_template_refused_by_checker") {
        return;
    }
    let (id, preview) = picked(&f, Q_ANNA, 1).await;
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_refused_after_run(
        &f,
        &step,
        "check_failed",
        "the number 2 is not from the calculator: only a slot prints it",
        &preview,
    );
    assert!(step.get("text").is_none(), "{step}");
}

#[tokio::test]
async fn danish_answer() {
    let t = scratch();
    let m = "SELECT SUM(i.amount) AS owed, COUNT(*) AS n FROM invoices i \
             JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";
    let tpl = "{param(p1)} skylder {money(owed)} fordelt på {int(n)} åbne fakturaer.";
    let f = fx(
        t.path(),
        &[reply(m, tpl, "lægger de åbne fakturaer sammen")],
    )
    .await;
    if no_calc("danish_answer") {
        return;
    }
    let (id, step) = ask_with(
        &f,
        json!({"question": "Hvad er saldoen for Anna Berg?", "dataset": "crm", "lang": "da"}),
    )
    .await;
    assert_eq!(step["kind"], "pick", "{step}");
    let preview = answer(&f, &id, json!({"pick": 1})).await;
    assert_eq!(preview["kind"], "preview", "{preview}");
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    assert_eq!(
        step["text"],
        "Anna Berg skylder 18.420,00 fordelt på 3 åbne fakturaer."
    );
    let line = step["method_line"].as_str().unwrap();
    assert_eq!(line, run_line(&preview, Lang::Da));
    assert!(line.starts_with("── metode: lagde alle"), "{line}");
    assert_eq!(
        step["footer"],
        "── præcis · ny metode · 0 personlige værdier sendt · 2/2 tal tjekket · calculator not in a box (weaker)"
    );
}

/// Review Focus 1: a resolved customer without invoices is never "owes 0".
#[tokio::test]
async fn no_rows_for_key_refuses_end_to_end() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    if no_calc("no_rows_for_key_refuses_end_to_end") {
        return;
    }
    // Anna Berg of Odense has no invoices.
    let (id, preview) = picked(&f, Q_ANNA, 2).await;
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_refused_after_run(
        &f,
        &step,
        "empty_for_key",
        "the method found no rows for Anna Berg",
        &preview,
    );
    assert!(records(&f, "blind_run").is_empty());
    // The ask has ended.
    let v = answer_as(&f, OWN, &id, json!({"run": true})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
}

/// The method ran and matched nothing: `empty_result`, worded like
/// `empty_for_key` (one text: `template::empty_result_reason`).
#[tokio::test]
async fn empty_result_refuses() {
    let t = scratch();
    let m = "SELECT SUM(i.amount) AS owed FROM invoices i \
             JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'overdue'";
    let f = fx(
        t.path(),
        &[reply(m, "{param(p1)} owes {money(owed)}.", "x")],
    )
    .await;
    if no_calc("empty_result_refuses") {
        return;
    }
    let (id, preview) = picked(&f, Q_ANNA, 1).await;
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_refused_after_run(
        &f,
        &step,
        "empty_result",
        saiife_shield::template::empty_result_reason(Lang::En),
        &preview,
    );
}

#[tokio::test]
async fn checker_refusal_end_to_end() {
    let t = scratch();
    // "in Q3" is outside the template grammar (`Q3`: a number not set off
    // by a space), so the planner would be asked again before the preview;
    // the same claim in words passes the parse and the checker refuses it.
    let tpl = "{param(p1)} owes {money(owed)} across {int(n)} invoices in the third \
               quarter.";
    let f = fx(t.path(), &[reply(M_BAL, tpl, "x")]).await;
    if no_calc("checker_refusal_end_to_end") {
        return;
    }
    let (id, preview) = picked(&f, Q_ANNA, 1).await;
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_refused_after_run(
        &f,
        &step,
        "check_failed",
        "the number third is not from the calculator: only a slot prints it",
        &preview,
    );
    // The method ran; no answer was shown.
    let runs = records(&f, "blind_run");
    assert_eq!(runs.len(), 1);
    assert!(runs[0]["answer_mac"].is_null(), "{:?}", runs[0]);
    // The brief's `in Q3` itself never reaches the run: the template parse
    // refuses it before the preview (`template_slot`, retried, R48-2).
    let t = scratch();
    let q3 = "{param(p1)} owes {money(owed)} across {int(n)} invoices in Q3.";
    let f = fx(t.path(), &vec![reply(M_BAL, q3, "x"); 4]).await;
    let (id, _) = ask_q(&f, Q_ANNA).await;
    let step = answer(&f, &id, json!({"pick": 1})).await;
    assert_refused(
        &step,
        "invalid_method",
        "the planner's method was not valid after 4 tries (template_slot)",
    );
    assert!(records(&f, "blind_run").is_empty());
}

#[tokio::test]
async fn list_cap_note() {
    let t = scratch();
    let m = "SELECT MAX(i.issued) AS issued, SUM(i.amount) AS amount FROM invoices i \
             JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 GROUP BY i.id";
    let f = fx(
        t.path(),
        &[reply(m, "{list(issued, amount)}", "lists the invoices")],
    )
    .await;
    if no_calc("list_cap_note") {
        return;
    }
    let (id, step) = ask_q(&f, "List the invoices of Søren Østergård.").await;
    assert_eq!(step["kind"], "preview", "{step}");
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    assert_eq!(step["cap_note"], "showing 100 of 250");
    let text = step["text"].as_str().unwrap();
    assert_eq!(text.lines().count(), 100);
    // Date cells print as dates (plan 45 carry).
    assert_eq!(text.lines().next(), Some("- 1 January 2025 · 100.00"));
    assert!(!text.contains("2025-01"), "{text}");
    assert_eq!(
        step["footer"],
        "── exact · new method · 0 personal values sent · 200/200 numbers checked · calculator not in a box (weaker)"
    );
}

#[tokio::test]
async fn stop_refuses() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let step = answer(&f, &id, json!({"run": false})).await;
    assert_refused(&step, "stopped", "stopped before the method ran");
    assert!(step.get("method_line").is_none(), "{step}");
    assert_eq!(outcomes(&f), ["shown", "stopped"]);
    assert!(records(&f, "blind_run").is_empty());
    let v = answer_as(&f, OWN, &id, json!({"run": true})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
}

#[tokio::test]
async fn yes_runs_but_shows_method() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    if no_calc("yes_runs_but_shows_method") {
        return;
    }
    let (_, step) = ask_with(
        &f,
        json!({"question": Q_SOREN, "dataset": "crm", "lang": "en", "yes": true}),
    )
    .await;
    assert_eq!(step["kind"], "answer", "{step}");
    // 250 invoices of 100.00 to 349.00.
    assert_eq!(
        step["text"],
        "Søren Østergård owes 56,125.00 across 250 invoices."
    );
    let preview = plan45_preview(&f, M_BAL, 1, "Søren Østergård, København");
    assert_eq!(
        step["method_line"],
        saiife_shield::answer::method_line(&preview, Lang::En).as_str()
    );
    assert_eq!(outcomes(&f), ["auto"]);
    assert_eq!(records(&f, "blind_run").len(), 1);
    // No preview step, no envelope without show_sent.
    assert!(step.get("envelope").is_none(), "{step}");
}

/// T2 M3: `yes` with `show_sent` shows no preview, so the answer carries
/// the exact envelope sent.
#[tokio::test]
async fn yes_show_sent_carries_the_envelope() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    if no_calc("yes_show_sent_carries_the_envelope") {
        return;
    }
    let (_, step) = ask_with(
        &f,
        json!({"question": Q_SOREN, "dataset": "crm", "lang": "en", "yes": true,
               "show_sent": true}),
    )
    .await;
    assert_eq!(step["kind"], "answer", "{step}");
    let ob = outbox(&f);
    assert_eq!(ob.len(), 1);
    let body: Value = serde_json::from_str(ob[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(step["envelope"], body["messages"][0]["content"]);
}

#[tokio::test]
async fn preview_required_blocks_yes() {
    let t = scratch();
    let f = fx_mode(
        t.path(),
        &[balance()],
        Mode::Personal,
        "preview_required = true\n",
    )
    .await;
    let (_, step) = ask_with(
        &f,
        json!({"question": Q_SOREN, "dataset": "crm", "lang": "en", "yes": true}),
    )
    .await;
    assert_refused(
        &step,
        "preview_required",
        &ask::preview_required_text("crm"),
    );
    assert_eq!(step["head"], ask::head_nothing_sent(Lang::En));
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_ask").is_empty());
    // Without --yes: the preview.
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
}

/// The follow-up's method: her invoices through a context symbol.
const M_HERS: &str = "SELECT COUNT(*) AS n FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1";
const T_HERS: &str = "There are {int(n)} invoices for {param(p1)}.";
/// The follow-up names no one (and no public value: `open` would be a
/// parameter of its own).
const Q_HERS: &str = "And her invoices?";

/// A reply whose `:p1` is the context entity `symbol` (R44-5).
fn context_reply(symbol: &str) -> String {
    json!({"method": M_HERS, "template": T_HERS, "intent": "counts her invoices",
           "context": [{"name": "p1", "symbol": symbol}]})
    .to_string()
}

/// Plan 44 R44-5 (T2 review I1): the session keeps the turn; "and her
/// invoices?" names no one, the planner uses the first turn's stand-in
/// through `context`, and the method binds the key that turn resolved; the
/// answer names her by the plain word only (R-C2). After `--new-session`
/// the old symbol is refused (fail closed) and the customer gets another.
#[tokio::test]
async fn follow_up_uses_session_symbol() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    if no_calc("follow_up_uses_session_symbol") {
        return;
    }
    let (id, _) = ask_q(&f, Q_SOREN).await;
    assert_eq!(
        answer(&f, &id, json!({"run": true})).await["kind"],
        "answer"
    );
    let first = envelope_of(&outbox(&f)[0]);
    let sym = first["params"][0]["symbol"].as_str().unwrap().to_string();
    assert!(first["context"].as_array().unwrap().is_empty());
    // The follow-up: no parameter of its own; the context holds the turn.
    script(&f, &[context_reply(&sym)]);
    let (id, step) = ask_q(&f, Q_HERS).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let env = envelope_of(&outbox(&f)[1]);
    assert!(env["params"].as_array().unwrap().is_empty(), "{env}");
    assert_eq!(
        env["context"],
        json!([{"question": "What is the balance of :p1?",
                "params": [{"name": "p1", "ty": "entity:customers", "symbol": sym}]}])
    );
    let text = step["text"].as_str().unwrap();
    assert!(text.contains("the customer"), "{text}");
    assert!(
        !text.contains("Søren") && !text.contains("København"),
        "{text}"
    );
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    // Søren's 250 invoices: his key was bound.
    assert_eq!(step["text"], "There are 250 invoices for the customer.");
    // The brief's own words: `open` is the question's `:p1` (a public
    // value), so the context entity is the next name, `p2`.
    let open = json!({
        "method": "SELECT COUNT(*) AS n FROM invoices i \
                   JOIN customers c ON c.id = i.customer_id \
                   WHERE c.id = :p2 AND i.status = :p1",
        "template": "There are {int(n)} {param(p1)} invoices for {param(p2)}.",
        "intent": "counts her open invoices",
        "context": [{"name": "p2", "symbol": sym}]});
    script(&f, &[open.to_string()]);
    let (id, step) = ask_q(&f, "And her open invoices?").await;
    assert_eq!(step["kind"], "preview", "{step}");
    let step = answer(&f, &id, json!({"run": true})).await;
    // Every second of Søren's invoices is open.
    assert_eq!(
        step["text"], "There are 125 open invoices for the customer.",
        "{step}"
    );
    // A symbol the context does not hold is never bound (retried, refused).
    script(&f, &vec![context_reply("Customer_ZZZZ"); 4]);
    let (_, step) = ask_q(&f, Q_HERS).await;
    assert_refused(
        &step,
        "invalid_method",
        "the planner's method was not valid after 4 tries (param_misuse)",
    );
    // A new session: no context, so the old symbol fails closed too ...
    script(&f, &vec![context_reply(&sym); 4]);
    let (_, step) = ask_with(
        &f,
        json!({"question": Q_HERS, "dataset": "crm",
               "lang": "en", "new_session": true}),
    )
    .await;
    assert_refused(
        &step,
        "invalid_method",
        "the planner's method was not valid after 4 tries (param_misuse)",
    );
    let ob = outbox(&f);
    let env = envelope_of(ob.last().unwrap());
    assert!(env["context"].as_array().unwrap().is_empty(), "{env}");
    // ... and the customer named again gets another stand-in.
    script(&f, &[balance()]);
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let ob = outbox(&f);
    let env = envelope_of(ob.last().unwrap());
    let sym2 = env["params"][0]["symbol"].as_str().unwrap();
    assert!(sym2.starts_with("Customer_"), "{sym2}");
    assert_ne!(sym2, sym.as_str());
    assert_eq!(records(&f, "blind_run").len(), 3);
}

#[tokio::test]
async fn blind_run_has_weaker_label() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    if no_calc("blind_run_has_weaker_label") {
        return;
    }
    let (id, _) = ask_q(&f, Q_SOREN).await;
    assert_eq!(
        answer(&f, &id, json!({"run": true})).await["kind"],
        "answer"
    );
    let runs = records(&f, "blind_run");
    assert_eq!(runs.len(), 1);
    let r = &runs[0];
    assert_eq!(r["ask"], id.as_str());
    assert_eq!(r["calculator"], saiife_system::sandbox::CALC_LABEL);
    assert!(r["calculator"].as_str().unwrap().contains("weaker"));
    assert!(r["landlock_abi"].as_u64().unwrap() > 0, "{r}");
    assert_eq!(r["seccomp"], true);
    assert!(r["netns"].is_boolean(), "{r}");
    assert_eq!(
        r["method"],
        saiife_shield::envelope::method_sha256(M_BAL).as_str()
    );
    let (m, _) = f.ctx.blind.live(&crm()).unwrap();
    assert_eq!(r["snapshot_sha256"], m.snapshot_sha256.as_str());
    // The band, unless the scrub took it (a band like `1-9` can match the
    // dataset's known values; plan 47's record scrub, fail closed).
    let scrubbed = records(&f, "blind_log_scrubbed")
        .iter()
        .any(|s| s["scrubbed_kind"] == "blind_run" && s["field"] == "rows_band");
    assert!(r["rows_band"] == "1-9" || scrubbed, "{r}");
}

/// R-C12: the run checks the role again; a lost one ends the ask, nothing
/// runs.
#[tokio::test]
async fn run_rechecks_the_role() {
    let t = scratch();
    let f = fx_mode(t.path(), &[balance()], Mode::Locked, BOTH).await;
    let v = call_as(
        &f,
        OTHER,
        OP_BLIND_ASK,
        json!({"question": Q_SOREN, "dataset": "crm", "lang": "en"}),
        vec![],
    )
    .await;
    assert_eq!(v["step"]["kind"], "preview", "{v}");
    let id = v["ask"].as_str().unwrap().to_string();
    set_policy(&f, &policy_text(true, ME_ONLY));
    let v = answer_as(&f, OTHER, &id, json!({"run": true})).await;
    assert_eq!(
        err(&v),
        ("forbidden".to_string(), ask::ROLE_LOST.to_string())
    );
    assert!(records(&f, "blind_run").is_empty());
    assert_eq!(records(&f, "blind_check_refused")[0]["reason"], "role_lost");
    let v = answer_as(&f, OTHER, &id, json!({"run": true})).await;
    assert_eq!(err(&v).0, "bad_request", "{v}");
}

/// M8: answered asks (kept for `methods approve`) are bounded per uid;
/// the oldest goes first, and none of them blocks a new ask.
#[tokio::test]
async fn answered_asks_are_bounded() {
    let t = scratch();
    let f = fx(t.path(), &vec![balance(); ask::MAX_ANSWERED_PER_UID + 1]).await;
    if no_calc("answered_asks_are_bounded") {
        return;
    }
    let mut ids = Vec::new();
    for _ in 0..=ask::MAX_ANSWERED_PER_UID {
        let (id, step) = ask_with(
            &f,
            json!({"question": Q_SOREN, "dataset": "crm", "lang": "en", "yes": true}),
        )
        .await;
        assert_eq!(step["kind"], "answer", "{step}");
        ids.push(id);
    }
    assert_eq!(is_answered(&f, &ids[0]), Err(ask::NO_SUCH_ASK.to_string()));
    for id in &ids[1..] {
        assert_eq!(is_answered(&f, id), Ok(true));
    }
    // Open asks are counted apart.
    for _ in 0..ask::MAX_OPEN_PER_UID {
        assert_eq!(ask_q(&f, Q_ANNA).await.1["kind"], "pick");
    }
}

// ---- T1 review M6: flows T1 did not test ----

#[tokio::test]
async fn too_many_pick_refuses() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, "What is the balance of Ida Holm?").await;
    assert_eq!(step["kind"], "pick", "{step}");
    assert_eq!(step["too_many"], true);
    assert_eq!(step["candidates"].as_array().unwrap().len(), MAX_CANDIDATES);
    let step = answer(&f, &id, json!({"pick": 0})).await;
    assert_refused(
        &step,
        "too_many",
        &format!("more than {MAX_CANDIDATES} of that customer name; write more of the name"),
    );
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn reply_leak_refuses() {
    let t = scratch();
    let f = fx(
        t.path(),
        &[reply(M_BAL, T_BAL, "sums what Søren Østergård owes")],
    )
    .await;
    let (_, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "refused", "{step}");
    assert_eq!(step["code"], "leak", "{step}");
    assert_eq!(step["head"], ask::head_no_answer(Lang::En));
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn envelope_block_refuses() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (_, step) = ask_q(&f, BLOCKED_Q).await;
    assert_eq!(step["kind"], "refused", "{step}");
    assert_eq!(step["code"], "blocked", "{step}");
    assert_eq!(step["head"], ask::head_nothing_sent(Lang::En));
    let reason = step["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("this would send ")
            && reason
                .ends_with("; nothing was sent. Rephrase the question, or ask without the name"),
        "{reason}"
    );
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
}

/// A question whose envelope the firewall stops: a customer's email
/// address left in the text.
const BLOCKED_Q: &str = "What is the balance of Søren Østergård, soren.oster@example.invalid?";

/// R48-1: at most 64 open asks per daemon (`busy`).
#[tokio::test]
async fn daemon_open_asks_are_capped() {
    let t = scratch();
    let users: Vec<String> = (0..16).map(|i| format!("\"u{i}\"")).collect();
    let extra = format!(
        "users = [\"me\", \"you\", {}]\napprovers = [\"me\"]\n",
        users.join(", ")
    );
    let f = fx_mode(t.path(), &[], Mode::Locked, &extra).await;
    let ask_as = |uid: u32| {
        call_as(
            &f,
            uid,
            OP_BLIND_ASK,
            json!({"question": Q_ANNA, "dataset": "crm", "lang": "en"}),
            vec![],
        )
    };
    for u in 0..16 {
        for _ in 0..ask::MAX_OPEN_PER_UID {
            let v = ask_as(2000 + u).await;
            assert_eq!(v["step"]["kind"], "pick", "{v}");
        }
    }
    assert_eq!(f.ctx.blind.asks.lock().unwrap().len(), ask::MAX_OPEN);
    let v = ask_as(OWN).await;
    assert_eq!(
        err(&v),
        (
            "busy".to_string(),
            format!(
                "Data Shield has {} open asks; try again in a moment",
                ask::MAX_OPEN
            )
        )
    );
}

/// R48-4: a reused method's footer names it; `blind_run` holds its id.
#[tokio::test]
async fn approved_method_footer() {
    let t = scratch();
    let f = fx(t.path(), &[]).await;
    if no_calc("approved_method_footer") {
        return;
    }
    let mid = approved(&f, Q_ANNA, M_BAL, T_BAL, MethodStatus::Active);
    let (id, preview) = picked(&f, Q_ANNA, 1).await;
    assert_eq!(preview["approved"], mid.as_str());
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["text"], "Anna Berg owes 19,419.00 across 4 invoices.");
    assert_eq!(
        step["footer"],
        format!(
            "── exact · method {mid} (approved) · 0 personal values sent · 2/2 numbers checked \
             · calculator not in a box (weaker)"
        )
    );
    assert_eq!(records(&f, "blind_run")[0]["method"], mid.as_str());
    assert!(outbox(&f).is_empty());
}

// ------------------------------------- plan 53: the calculator of an answer

const CALC_LABEL: &str = saiife_system::sandbox::CALC_LABEL;

/// Anna Berg of Aarhus, asked and run: the answer step. `f`'s planner
/// script is [`balance`].
async fn run_anna(f: &Fx) -> Value {
    let (id, _) = picked(f, Q_ANNA, 1).await;
    answer(f, &id, json!({"run": true})).await
}

/// An answer from the labelled process: the footer and `blind_run` say
/// [`CALC_LABEL`]; nothing says "calculator box".
fn assert_process_answer(f: &Fx, step: &Value) {
    assert_eq!(step["kind"], "answer", "{step}");
    let footer = step["footer"].as_str().unwrap();
    assert!(footer.ends_with(&format!(" · {CALC_LABEL}")), "{footer}");
    assert!(!step.to_string().contains("calculator box"), "{step}");
    let runs = records(f, "blind_run");
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0]["calculator"], CALC_LABEL);
    assert!(runs[0]["image"].is_null(), "{}", runs[0]);
}

/// R53-1 `"box"`: the method runs in the box; every surface names it and
/// nothing says weaker.
#[cfg(feature = "calc-box")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_mode_answers_from_box() {
    // the box seams are process-wide: no other test runs meanwhile
    let _hold = calcbox_fx::env_exclusive();
    let t = scratch();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let _env = calcbox_fx::seams(&root);
    let calc = format!("mode = \"box\"\n{}", calcbox_fx::trust_seed());
    let f = fx_calc(&root, &[balance()], &calc).await;
    if no_calc("box_mode_answers_from_box") {
        return;
    }
    let state = root.join("state");
    let image = calcbox_fx::add_image(
        &root,
        &image_paths(&state),
        "shield\n",
        Some(calcbox_fx::SEED),
    );
    let step = run_anna(&f).await;
    assert_eq!(step["kind"], "answer", "{step}");
    assert_eq!(
        step["text"],
        "Anna Berg owes 19,419.00 NOK across 4 invoices."
    );
    assert_eq!(
        step["footer"],
        "── exact · new method · 0 personal values sent · 2/2 numbers checked · calculator box"
    );
    assert!(!step.to_string().contains("weaker"), "{step}");
    let runs = records(&f, "blind_run");
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0]["calculator"], "calculator box");
    assert_eq!(runs[0]["image"], image.as_str());
    assert_eq!(records(&f, "blind_calc_box")[0]["action"], "start");
    assert_eq!(f.ctx.blind.calcboxes.status().len(), 1);
    f.ctx.blind.calcboxes.stop_all().await;
    assert_eq!(calcbox_fx::box_dirs(&state), Vec::<String>::new());
}

/// R53-1 `"auto"` on a host without `/dev/kvm`: the labelled process.
#[cfg(feature = "calc-box")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_without_kvm_is_labelled() {
    // the box seams are process-wide: no other test runs meanwhile
    let _hold = calcbox_fx::env_exclusive();
    let t = scratch();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let env = calcbox_fx::seams(&root);
    env.set(saiife_daemon::blind::calcbox::NO_KVM_SEAM, "1");
    let calc = format!("mode = \"auto\"\n{}", calcbox_fx::trust_seed());
    let f = fx_calc(&root, &[balance()], &calc).await;
    if no_calc("auto_without_kvm_is_labelled") {
        return;
    }
    let state = root.join("state");
    calcbox_fx::add_image(
        &root,
        &image_paths(&state),
        "shield\n",
        Some(calcbox_fx::SEED),
    );
    let step = run_anna(&f).await;
    assert_process_answer(&f, &step);
    // no box was started or refused: `usable` sent the run to the process
    assert!(records(&f, "blind_calc_box").is_empty());
    assert!(f.ctx.blind.calcboxes.status().is_empty());
    assert_eq!(calcbox_fx::box_dirs(&state), Vec::<String>::new());
}

/// R53-4 in `"auto"`: an image whose guest speaks another job version is
/// stopped and the answer comes from the labelled process.
#[cfg(feature = "calc-box")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_image_falls_back_labelled() {
    // the box seams are process-wide: no other test runs meanwhile
    let _hold = calcbox_fx::env_exclusive();
    let t = scratch();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let env = calcbox_fx::seams(&root);
    env.set("FAKE_CH_CALC_PONG_BUMP", "1");
    let calc = format!("mode = \"auto\"\n{}", calcbox_fx::trust_seed());
    let f = fx_calc(&root, &[balance()], &calc).await;
    if no_calc("stale_image_falls_back_labelled") {
        return;
    }
    let state = root.join("state");
    calcbox_fx::add_image(
        &root,
        &image_paths(&state),
        "shield\n",
        Some(calcbox_fx::SEED),
    );
    let step = run_anna(&f).await;
    assert_process_answer(&f, &step);
    let refused = records(&f, "blind_calc_box");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["action"], "refused");
    assert_eq!(
        refused[0]["reason"],
        saiife_daemon::blind::calcbox::IMAGE_STALE_TEXT
    );
    assert_eq!(calcbox_fx::box_dirs(&state), Vec::<String>::new());
}

/// R53-1 `"box"` with no image: refused with `box_unavailable` and its
/// fixed reason; nothing ran and the planner never sees the class.
#[cfg(feature = "calc-box")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_mode_refuses_without_box() {
    // the box seams are process-wide: no other test runs meanwhile
    let _hold = calcbox_fx::env_exclusive();
    let t = scratch();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let _env = calcbox_fx::seams(&root);
    let calc = format!("mode = \"box\"\n{}", calcbox_fx::trust_seed());
    let f = fx_calc(&root, &[balance()], &calc).await;
    let step = run_anna(&f).await;
    assert_box_refused(&f, &step, saiife_daemon::blind::calcbox::NO_IMAGE_TEXT);
    assert!(f.ctx.blind.calcboxes.status().is_empty());
    assert_eq!(
        calcbox_fx::box_dirs(&root.join("state")),
        Vec::<String>::new()
    );
}

/// M2 (supersedes R53-5's personal clause): a personal daemon never runs
/// an unsigned or unknown-key image. `"box"` refuses with the store's
/// fixed text and a `blind_calc_box {action: refused}` record, before any
/// VMM starts.
#[cfg(feature = "calc-box")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_mode_refuses_untrusted_image_personal() {
    for signer in [None, Some(calcbox_fx::OTHER_SEED)] {
        let _hold = calcbox_fx::env_exclusive();
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let _env = calcbox_fx::seams(&root);
        let calc = format!("mode = \"box\"\n{}", calcbox_fx::trust_seed());
        let f = fx_calc(&root, &[balance()], &calc).await;
        let state = root.join("state");
        calcbox_fx::add_image(&root, &image_paths(&state), "shield\n", signer);
        let step = run_anna(&f).await;
        assert_box_refused(&f, &step, saiife_boxhost::vmm::UNTRUSTED_CALC_IMAGE);
        let boxes = records(&f, "blind_calc_box");
        assert_eq!(boxes.len(), 1, "{boxes:?}");
        assert_eq!(boxes[0]["action"], "refused");
        assert_eq!(
            boxes[0]["reason"],
            saiife_boxhost::vmm::UNTRUSTED_CALC_IMAGE
        );
        assert!(!state.join("blind/calc-ids").exists(), "an id was taken");
        assert!(!state.join("calc-run").exists(), "a box dir was made");
        assert!(f.ctx.blind.calcboxes.status().is_empty());
    }
}

/// M2 in `"auto"`: an unsigned or unknown-key image is no usable image;
/// the answer comes from the labelled process and nothing says "calculator
/// box".
#[cfg(feature = "calc-box")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_untrusted_image_is_labelled_personal() {
    for signer in [None, Some(calcbox_fx::OTHER_SEED)] {
        let _hold = calcbox_fx::env_exclusive();
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let _env = calcbox_fx::seams(&root);
        let calc = format!("mode = \"auto\"\n{}", calcbox_fx::trust_seed());
        let f = fx_calc(&root, &[balance()], &calc).await;
        if no_calc("auto_untrusted_image_is_labelled_personal") {
            return;
        }
        let state = root.join("state");
        calcbox_fx::add_image(&root, &image_paths(&state), "shield\n", signer);
        let step = run_anna(&f).await;
        assert_process_answer(&f, &step);
        assert!(records(&f, "blind_calc_box").is_empty());
        assert!(f.ctx.blind.calcboxes.status().is_empty());
        assert_eq!(calcbox_fx::box_dirs(&state), Vec::<String>::new());
    }
}

/// A `box_unavailable` refusal: no `blind_run`, a `blind_check_refused`
/// with the class, no method line (nothing ran), and the one planner
/// request is the one before the preview: none after it, none naming the
/// class.
fn assert_box_refused(f: &Fx, step: &Value, reason: &str) {
    assert_refused(step, "box_unavailable", reason);
    assert_eq!(step["head"], ask::head_no_answer(Lang::En), "{step}");
    assert!(step["method_line"].is_null(), "{step}");
    assert!(records(f, "blind_run").is_empty());
    let r = records(f, "blind_check_refused");
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0]["reason"], "box_unavailable");
    let ob = outbox(f);
    assert_eq!(ob.len(), 1, "the planner was asked again: {ob:?}");
    assert!(!ob.iter().any(|e| e.to_string().contains("box_unavailable")));
    assert!(!saiife_shield::firewall::PLANNER_ERROR_CLASSES.contains(&"box_unavailable"));
}

/// Built without `calc-box`: `"box"` refuses with `NOT_BUILT_TEXT`;
/// `"auto"` answers from the labelled process.
#[cfg(not(feature = "calc-box"))]
#[tokio::test]
async fn not_built_refuses_box_mode() {
    let t = scratch();
    let f = fx_calc(t.path(), &[balance()], "mode = \"box\"\n").await;
    let step = run_anna(&f).await;
    assert_box_refused(&f, &step, saiife_daemon::blind::calcbox::NOT_BUILT_TEXT);
    let t = scratch();
    let f = fx_calc(t.path(), &[balance()], "mode = \"auto\"\n").await;
    if no_calc("not_built_refuses_box_mode") {
        return;
    }
    let step = run_anna(&f).await;
    assert_process_answer(&f, &step);
}

/// Plan 49 T6 (R49-2): a quoted phrase leaves as `:p1` (tag `phrase`),
/// binds locally, crosses the calculator job as `Bound::Phrase` and counts
/// the notes that contain it.
#[tokio::test]
async fn quoted_phrase_runs_end_to_end() {
    let t = scratch();
    let method = "SELECT COUNT(*) AS n FROM invoices i WHERE i.notes LIKE :p1";
    let f = fx(
        t.path(),
        &[reply(
            method,
            "{int(n)} invoices.",
            "counts the matching notes",
        )],
    )
    .await;
    if no_calc("quoted_phrase_runs_end_to_end") {
        return;
    }
    let (id, step) = ask_q(&f, "How many invoices have the note 'Reminder sent'?").await;
    assert_eq!(step["kind"], "preview", "{step}");
    let text = step["text"].as_str().unwrap();
    assert!(
        text.contains("whose notes contains \"Reminder sent\" (a–z in any case)"),
        "{text}"
    );
    let ob = outbox(&f);
    let env = envelope_of(&ob[0]);
    assert_eq!(env["question"], "How many invoices have the note :p1?");
    assert_eq!(env["params"][0]["ty"], "phrase");
    assert!(!env.to_string().contains("eminder"), "{env}");
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    let want: i64 = rusqlite::Connection::open(&f.sqlite)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM invoices WHERE notes LIKE '%reminder sent%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(want > 0);
    assert_eq!(step["text"], format!("{want} invoices."));
}

// ---- plan 49 T9b: the new prompts in the flow ----

#[tokio::test]
async fn prompts_never_logged() {
    let t = scratch();
    let m = "SELECT SUM(i.amount) AS total FROM invoices i \
             WHERE i.issued >= :p1_from AND i.issued < :p1_to";
    let tpl = "The invoices of {param(p1)} total {money(total, NOK)}.";
    let f = fx(
        t.path(),
        &[
            balance(),
            over(),
            reply(m, tpl, "sums the invoices of the period"),
        ],
    )
    .await;
    mija_detector(&f);
    let (id, step) = ask_q(&f, Q_MIJA).await;
    assert_eq!(step["kind"], "did_you_mean", "{step}");
    let step = answer(&f, &id, json!({"did_you_mean": 2})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let (id, step) = ask_nolang_as(&f, OWN, Q_OVER).await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    let step = answer(&f, &id, json!({"number_reading": 1})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let (id, step) = ask_q(&f, "What is the invoice total in Q3?").await;
    assert_eq!(step["kind"], "period_year", "{step}");
    let step = answer(&f, &id, json!({"period_year": 1987})).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let (_, step) = ask_q(&f, "Show the first 3 invoices of Søren Østergård.").await;
    assert_eq!(step["kind"], "row_order", "{step}");
    let logs = raw_dir(&f.audit);
    let ob = raw_dir(&f.ctx.blind.root.join("outbox"));
    assert_eq!(outbox(&f).len(), 3);
    assert!(logs.contains("blind_resolve"), "nothing was written");
    for w in [
        "Mija",
        "Quistgaard",
        "10.000",
        "10,000",
        "Q3 1987",
        "the first 3",
    ] {
        assert!(!logs.contains(w), "{w} in the audit log");
        assert!(!ob.contains(w), "{w} in the outbox");
    }
    // Nothing remembered without a yes.
    assert!(!prefs_path(&f, OWN).exists());
}

const M_TOP_STATUS: &str = "SELECT i.status AS status, COUNT(*) AS n FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p2 \
    GROUP BY i.status ORDER BY n DESC LIMIT :p1";

#[tokio::test]
async fn tie_note_in_answer() {
    let t = scratch();
    let f = fx(
        t.path(),
        &[reply(M_TOP_STATUS, "{list(status, n)}", "counts by status")],
    )
    .await;
    if no_calc("tie_note_in_answer") {
        return;
    }
    // Søren has 125 paid and 125 open invoices: the top 1 cuts a tie.
    let (id, step) = ask_q(
        &f,
        "Which are the top 1 invoice statuses of Søren Østergård?",
    )
    .await;
    assert_eq!(step["kind"], "preview", "{step}");
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    assert_eq!(
        step["tie_note"], "(the next row ties with row 1; the method's order cut the list here)",
        "{step}"
    );
    assert_eq!(step["text"].as_str().unwrap().lines().count(), 1, "{step}");
    assert!(step.get("hidden").is_none(), "{step}");
}

/// Søren's email, as the fixture holds it.
fn soren_email(f: &Fx) -> String {
    let c = rusqlite::Connection::open(&f.sqlite).unwrap();
    c.query_row("SELECT email FROM customers WHERE id = 1", [], |r| {
        r.get::<_, String>(0)
    })
    .unwrap()
}

#[tokio::test]
async fn masked_answer_lists_hidden() {
    let t = scratch();
    let m = "SELECT c.email AS email FROM customers c WHERE c.id = :p1";
    let f = fx(t.path(), &[reply(m, "{list(email)}", "shows the email")]).await;
    // R49-6: strictly the method prints an identifier; masked it passes.
    let (m0, _) = f.ctx.blind.live(&crm()).unwrap();
    let d = draft_of(&f, Q_SOREN);
    let e = validate(m, &m0.schema, &m0.public, &d.params).unwrap_err();
    assert_eq!(e.class, saiife_shield::sql::ErrorClass::IdentifierOutput);
    if no_calc("masked_answer_lists_hidden") {
        return;
    }
    let (id, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    assert_eq!(step["text"], "- [hidden A]", "{step}");
    assert_eq!(
        step["hidden"],
        json!([{"label": "A", "column": "customers.email"}]),
        "{step}"
    );
    // The value is nowhere: not in the step, the audit or the outbox.
    let email = soren_email(&f);
    assert!(email.contains('@'), "{email}");
    assert!(!step.to_string().contains(&email), "{step}");
    let (local, _) = email.split_once('@').unwrap();
    assert!(!step.to_string().contains(local), "{step}");
    assert!(!raw_dir(&f.audit).contains(&email));
    assert!(!raw_dir(&f.ctx.blind.root.join("outbox")).contains(&email));
    assert!(records(&f, "blind_check_refused").is_empty());
    assert_eq!(records(&f, "blind_run").len(), 1);
}

#[tokio::test]
async fn masked_null_prints_none() {
    let t = scratch();
    let m = "SELECT c.phone AS phone FROM customers c WHERE c.id = :p1";
    let f = fx(t.path(), &[reply(m, "{list(phone)}", "shows the phone")]).await;
    if no_calc("masked_null_prints_none") {
        return;
    }
    let (id, step) = ask_q(&f, Q_SOREN).await;
    assert_eq!(step["kind"], "preview", "{step}");
    let step = answer(&f, &id, json!({"run": true})).await;
    assert_eq!(step["kind"], "answer", "{step}");
    // Empty: the marker, no label and nothing to reveal.
    assert_eq!(step["text"], "- [none]", "{step}");
    assert!(step.get("hidden").is_none(), "{step}");
}

// ---- restored from main (data-shield-next interim I2 tests) ----
//
// On main these four refused locally "until T9" because the wire had no
// prompt yet. Plan 49 T9b added the prompts, so each now asks instead of
// refusing at once. The safety property is unchanged and asserted here:
// nothing is sent to the planner before the user answers, declining still
// refuses with the same fixed text, and the refusal ends the ask.

#[tokio::test]
async fn ambiguous_number_refuses_without_sending() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    // No `lang` and no locale known: `10.000` could be ten or ten thousand.
    let (id, step) = ask_with(
        &f,
        json!({"question": "How many invoices over 10.000?", "dataset": "crm"}),
    )
    .await;
    assert_eq!(step["kind"], "number_reading", "{step}");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    // Neither reading: refused locally, nothing sent, the ask ends.
    let step = answer(&f, &id, json!({"number_reading": 0})).await;
    assert_refused(&step, "bad_literal", saiife_shield::lang::AMBIGUOUS_NUMBER);
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    let v = answer_as(&f, OWN, &id, json!({"number_reading": 1})).await;
    assert_eq!(
        err(&v),
        ("bad_request".to_string(), ask::NO_SUCH_ASK.to_string()),
        "{v}"
    );
    assert!(outbox(&f).is_empty());
}

#[tokio::test]
async fn scale_over_two_numbers_refuses_without_sending() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, "How many invoices between 1 and 2 million?").await;
    assert_eq!(step["kind"], "scale_reading", "{step}");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    let step = answer(&f, &id, json!({"scale_reading": 0})).await;
    assert_refused(
        &step,
        "bad_literal",
        saiife_shield::question::ONE_SCALE_TWO_NUMBERS,
    );
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
}

#[tokio::test]
async fn yearless_period_refuses_without_sending() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    let (id, step) = ask_q(&f, "What was the revenue in Q3?").await;
    assert_eq!(step["kind"], "period_year", "{step}");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    // No year given: refused locally (fail closed).
    let step = answer(&f, &id, json!({"period_year": null})).await;
    assert_refused(&step, "bad_literal", "no year given");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    // The refusal ended the ask.
    let v = answer_as(&f, OWN, &id, json!({"pick": 1})).await;
    assert_eq!(
        err(&v),
        ("bad_request".to_string(), ask::NO_SUCH_ASK.to_string()),
        "{v}"
    );
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
}

#[tokio::test]
async fn several_suggestions_refuse_without_sending() {
    let t = scratch();
    let f = fx(t.path(), &[balance()]).await;
    // "Emia Jensen" is equally close to several customers' names (`Emma`,
    // `Emil`). All of them are offered; nothing binds or is sent until the
    // user picks one, and "none of these" never binds a guess.
    f.ctx
        .blind
        .set_test_detector(Some(Arc::new(ListDetector::new(&[(
            "Emia Jensen",
            SpanLabel::Person,
        )]))));
    let (id, step) = ask_q(&f, "What is the balance of Emia Jensen?").await;
    assert_eq!(step["kind"], "did_you_mean", "{step}");
    assert!(step["suggestions"].as_array().unwrap().len() >= 2, "{step}");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    // A wrong answer shape binds nothing.
    for a in [json!({"did_you_mean": true}), json!({"did_you_mean": 9})] {
        let v = answer_as(&f, OWN, &id, a.clone()).await;
        assert_eq!(err(&v).0, "bad_request", "{a}: {v}");
    }
    assert!(outbox(&f).is_empty());
    // "None of these": the name waits for the keep-as-text touch.
    let step = answer(&f, &id, json!({"did_you_mean": 0})).await;
    assert_eq!(step["kind"], "keep_name", "{step}");
    assert!(outbox(&f).is_empty());
    assert!(records(&f, "blind_send").is_empty());
    // One suggestion keeps the did_you_mean step.
    f.ctx.blind.set_test_detector(Some(detector()));
    let (_, step) = ask_q(&f, Q_TYPO).await;
    assert_eq!(step["kind"], "did_you_mean", "{step}");
}
