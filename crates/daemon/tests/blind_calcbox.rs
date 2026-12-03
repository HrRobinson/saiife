//! Data Shield calculator boxes (plan 53 Task 2): the daemon's
//! `CalcBoxes` boots a calculator VM per live snapshot through plan 52's box
//! layer and runs checked methods in it. Offline: the VMM is
//! `saiife-fake-ch` (`cargo build -p saiife-boxhost --features fake --bin
//! saiife-fake-ch`) launched directly through the debug seam
//! `SAIIFE_TEST_CALCBOX_CH`; its `FAKE_CH_CALC_GUEST` runs the debug guest
//! `saiife __calc-guest --stdio` (`cargo build -p saiife`) on each vsock
//! connection; the data image is a raw copy (`SAIIFE_TEST_CALCBOX_RAW_DATA`).
//! The seams are environment variables: one test at a time.
#![cfg(all(target_os = "linux", feature = "calc-box"))]

#[path = "common/bins.rs"]
mod bins;
#[path = "common/calcbox.rs"]
mod calcbox_fx;
#[path = "../../shield/tests/common/mod.rs"]
mod common;

use calcbox_fx::{add_image, public_hex, seams, shield_manifest, OTHER_SEED, SEED};
use saiife_audit::{ChainWriter, WriterOptions};
use saiife_boxhost::image::sign;
use saiife_boxhost::pins::sha256_file;
use saiife_boxhost::vmm::UNTRUSTED_CALC_IMAGE;
use saiife_daemon::blind::calc::{self, Calculator, HeldSnapshot};
use saiife_daemon::blind::calcbox::{
    BoxError, BOX_LABEL, BOX_UNAVAILABLE_TEXT, IDLE_SEAM, IMAGE_STALE_TEXT, WAIT_SEAM,
};
use saiife_daemon::box_images::ImagePaths;
use saiife_daemon::ops::{Ctx, CtxInit, Mode, PolicyState};
use saiife_daemon::writer::{self, WriterConfig};
use saiife_policy::{Directory, FixedDirectory, Fsync};
use saiife_shield::calc::Caps;
use saiife_shield::calc_proto::{CalcAnswer, CalcJob, CALC_JOB_VERSION};
use saiife_shield::schema::DatasetName;
use saiife_shield::snapshot::hash_file;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BALANCE: &str = "SELECT SUM(i.amount) AS owed, c.credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";

/// The env seams are process-wide: one test at a time.
static SEAMS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn scratch() -> tempfile::TempDir {
    let base = std::env::var_os("SAIIFE_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    std::fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("cb")
        .tempdir_in(base)
        .unwrap()
}

fn landlock() -> bool {
    saiife_system::sandbox::landlock_abi() > 0
}

struct World {
    /// Restores the seams when the world goes (declared first: dropped
    /// first, before the scratch dir).
    _env: calcbox_fx::EnvGuard,
    _tmp: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    audit: PathBuf,
    ctx: Arc<Ctx>,
    image: String,
    ds: DatasetName,
}

/// How a world is made.
struct Opts {
    mode: Mode,
    /// `[blind.calc]` lines after `mode = "box"`.
    calc: String,
    /// The image's signer, if any.
    signer: Option<[u8; 32]>,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            mode: Mode::Personal,
            calc: format!("image_keys = [\"{}\"]\n", public_hex(&SEED)),
            signer: Some(SEED),
        }
    }
}

fn world(o: Opts) -> World {
    let tmp = scratch();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let env = seams(&root);
    let audit = root.join("audit");
    let state = root.join("state");
    std::fs::create_dir_all(&audit).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: o.mode.as_str().into(),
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
    let dirs: Arc<dyn Directory + Send + Sync> = Arc::new(FixedDirectory::from_text(
        "me:x:1000:1000::/home/me:/bin/sh\nsaiife:x:999:999::/var/lib/saiife:/bin/sh\n",
        "",
    ));
    let paths = ImagePaths {
        records: state.join("image-records"),
        images: state.join("images"),
    };
    let own_uid = match o.mode {
        Mode::Locked => 999,
        Mode::Personal => rustix::process::getuid().as_raw(),
    };
    if o.mode == Mode::Locked {
        env.set("SAIIFE_TEST_BOX_ROOT", root.join("lockroot"));
    }
    let ctx = Arc::new(Ctx::new(CtxInit {
        audit_dir: audit.clone(),
        mode: o.mode,
        own_uid,
        own_user: "saiife".into(),
        box_images: Some(paths.clone()),
        ..CtxInit::minimal(handle, cfg, dirs, &state)
    }));
    let conf = root.join("config.toml");
    std::fs::write(
        &conf,
        format!("version = 2\n\n[blind.calc]\nmode = \"box\"\n{}", o.calc),
    )
    .unwrap();
    let l = saiife_policy::load_system(&conf).unwrap();
    *ctx.policy.lock().unwrap() =
        PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
    let image = add_image(&root, &paths, "shield image\n", o.signer);
    World {
        _env: env,
        _tmp: tmp,
        root,
        state,
        audit,
        ctx,
        image,
        ds: "crm".parse().unwrap(),
    }
}

impl World {
    /// The seams of this world (restored when it goes).
    fn env(&self) -> &calcbox_fx::EnvGuard {
        &self._env
    }

    /// Loads a new `[blind.calc]` (after `mode = "box"`).
    fn set_calc(&self, calc: &str) {
        let conf = self.root.join("config.toml");
        std::fs::write(
            &conf,
            format!("version = 2\n\n[blind.calc]\nmode = \"box\"\n{calc}"),
        )
        .unwrap();
        let l = saiife_policy::load_system(&conf).unwrap();
        *self.ctx.policy.lock().unwrap() =
            PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
    }

    /// The dataset's dir, as the daemon keeps it.
    fn dataset_dir(&self, name: &str) -> PathBuf {
        self.state.join("blind/datasets").join(name)
    }

    /// A snapshot of the fixture (plus `heavy` invoices: another build)
    /// under `<dataset>/live-<tag>/`, held as an ask holds it.
    fn held(&self, name: &str, tag: &str, heavy: i64) -> HeldSnapshot {
        let dir = self.dataset_dir(name).join(format!("live-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snapshot.sqlite");
        if !path.exists() {
            let db = common::fixture();
            if heavy > 0 {
                common::heavy(&db, heavy);
            }
            db.execute("VACUUM INTO ?1", [path.to_str().unwrap()])
                .unwrap();
        }
        HeldSnapshot::hold(
            &path,
            &self.dataset_dir(name).join("held"),
            hash_file(&path).unwrap(),
        )
        .unwrap()
    }

    fn calc_run(&self) -> PathBuf {
        self.state.join("calc-run")
    }

    /// The box dirs under the calc dir.
    fn box_dirs(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.calc_run())
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    /// Every `blind_calc_box` record so far.
    fn records(&self) -> Vec<Value> {
        let mut files: Vec<_> = std::fs::read_dir(&self.audit)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        files.sort();
        files
            .iter()
            .flat_map(|f| {
                std::fs::read_to_string(f)
                    .unwrap()
                    .lines()
                    .map(|l| serde_json::from_str::<Value>(l).unwrap())
                    .collect::<Vec<_>>()
            })
            .filter(|r| r["kind"] == "blind_calc_box")
            .collect()
    }

    fn actions(&self, action: &str) -> Vec<Value> {
        self.records()
            .into_iter()
            .filter(|r| r["action"] == action)
            .collect()
    }

    async fn run(
        &self,
        held: &HeldSnapshot,
        job: CalcJob,
    ) -> Result<saiife_daemon::blind::calcbox::BoxRun, BoxError> {
        self.ctx
            .blind
            .calcboxes
            .run(&self.ctx, &self.ds, held, job)
            .await
    }

    /// Stops every box; nothing may be left in the calc dir.
    async fn done(self) {
        self.ctx.blind.calcboxes.stop_all().await;
        assert_eq!(self.box_dirs(), Vec::<String>::new());
    }
}

/// A job as plan 48 builds it (the snapshot fields are replaced).
fn job(wall_ms: u64) -> CalcJob {
    let mut p = common::entity(1);
    p.display = "Soren Hansen p53-t2-name".into();
    CalcJob {
        v: CALC_JOB_VERSION,
        snapshot: PathBuf::from("/nowhere"),
        snapshot_sha256: String::new(),
        schema: common::schema(),
        public: common::public(),
        method: BALANCE.into(),
        checks: vec![],
        params: vec![p],
        caps: Caps {
            wall_ms,
            ..Caps::default()
        },
        mask_identifiers: false,
    }
}

/// An answer with its timing zeroed.
fn norm(a: &CalcAnswer) -> CalcAnswer {
    let mut a = a.clone();
    if let CalcAnswer::Ok { result, .. } = &mut a {
        result.ms = 0;
    }
    a
}

async fn wait_until(what: &str, limit: Duration, f: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < limit, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

macro_rules! need_landlock {
    ($name:literal) => {
        if !landlock() {
            eprintln!("{}: skipped: this kernel has no Landlock", $name);
            return;
        }
    };
}

// ---------------------------------------------------------------- lifecycle

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_run_boots_and_answers() {
    need_landlock!("first_run_boots_and_answers");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    let b = w.run(&held, job(10_000)).await.unwrap();
    // M2: a box runs a signed image only; it names the key that verified
    assert_eq!(b.key, seed_key(), "{b:?}");
    assert_eq!(b.label(), BOX_LABEL);
    assert_eq!(b.image, w.image);
    assert!(matches!(b.answer, CalcAnswer::Ok { .. }), "{b:?}");
    // the same answer as stage 1's process on the same snapshot
    let p = calc::run(
        &w.ctx,
        &w.ds,
        &held,
        job(10_000),
        Some(&Calculator::Process),
    )
    .await
    .unwrap();
    assert_eq!(p.calculator, Calculator::Process);
    assert_eq!(norm(&b.answer), norm(&p.answer));
    let starts = w.actions("start");
    assert_eq!(starts.len(), 1, "{starts:?}");
    assert_eq!(starts[0]["dataset"], "crm");
    assert_eq!(starts[0]["image"], w.image.as_str());
    assert_eq!(starts[0]["data_sha256"].as_str().unwrap().len(), 64);
    // not in the box store: `box ls` never sees it
    assert!(!saiife_daemon::box_ops::dir_in(&w.state).join("c1").exists());
    assert_eq!(w.box_dirs(), vec!["c1"]);
    let st = w.ctx.blind.calcboxes.status();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].state, "running");
    assert_eq!(st[0].dataset, "crm");
    assert_eq!(st[0].key, seed_key());
    assert!(st[0].data_bytes > 0);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_run_reuses_box() {
    need_landlock!("second_run_reuses_box");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    let a = w.run(&held, job(10_000)).await.unwrap();
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(norm(&a.answer), norm(&b.answer));
    assert_eq!(w.actions("start").len(), 1);
    assert_eq!(w.box_dirs(), vec!["c1"]);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_mid_ask_keeps_old_box() {
    need_landlock!("refresh_mid_ask_keeps_old_box");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    // the ask holds build A; a refresh makes B live
    let a = w.held("crm", "a", 0);
    let b = w.held("crm", "b", 10);
    w.run(&a, job(10_000)).await.unwrap();
    let starts = w.actions("start");
    assert_eq!(starts.len(), 1);
    // the box reads A's bytes (a raw copy here)
    let sha_a = sha256_file(a.path()).unwrap();
    assert_eq!(starts[0]["data_sha256"], sha_a.as_str());
    assert_eq!(
        sha256_file(&w.calc_run().join("c1/data.img")).unwrap(),
        sha_a
    );
    // A again: the same box
    w.run(&a, job(10_000)).await.unwrap();
    assert_eq!(w.actions("start").len(), 1);
    // B: a second box
    w.run(&b, job(10_000)).await.unwrap();
    let starts = w.actions("start");
    assert_eq!(starts.len(), 2);
    assert_eq!(
        starts[1]["data_sha256"],
        sha256_file(b.path()).unwrap().as_str()
    );
    assert_eq!(w.box_dirs(), vec!["c1", "c2"]);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseded_box_stops_when_released() {
    need_landlock!("superseded_box_stops_when_released");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let a = w.held("crm", "a", 0);
    let b = w.held("crm", "b", 10);
    w.run(&a, job(10_000)).await.unwrap();
    w.run(&b, job(10_000)).await.unwrap();
    assert_eq!(w.box_dirs(), vec!["c1", "c2"]);
    // the last holder of A goes: its box stops within a reaper tick
    drop(a);
    wait_until("A's box to stop", Duration::from_secs(10), || {
        w.box_dirs() == vec!["c2"]
    })
    .await;
    wait_until("the stop record", Duration::from_secs(5), || {
        !w.actions("stop").is_empty()
    })
    .await;
    let stops = w.actions("stop");
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert_eq!(stops[0]["reason"], "superseded");
    // B's box (live) runs on
    let st = w.ctx.blind.calcboxes.status();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].state, "running");
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_box_stops() {
    need_landlock!("idle_box_stops");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.env().set(IDLE_SEAM, "1000");
    let held = w.held("crm", "a", 0);
    w.run(&held, job(10_000)).await.unwrap();
    wait_until("the idle stop", Duration::from_secs(10), || {
        w.box_dirs().is_empty()
    })
    .await;
    wait_until("the stop record", Duration::from_secs(5), || {
        !w.actions("stop").is_empty()
    })
    .await;
    assert_eq!(w.actions("stop")[0]["reason"], "idle");
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_boxes_respected() {
    need_landlock!("max_boxes_respected");
    let _g = SEAMS.lock().await;
    let mut o = Opts::default();
    o.calc.push_str("max_boxes = 1\n");
    let w = world(o);
    w.env().set(WAIT_SEAM, "1500");
    let a = w.held("crm", "a", 0);
    w.run(&a, job(10_000)).await.unwrap();
    // a second dataset: waits for room, then refused
    let shop: DatasetName = "shop".parse().unwrap();
    let s = w.held("shop", "a", 3);
    let t0 = Instant::now();
    let r = w
        .ctx
        .blind
        .calcboxes
        .run(&w.ctx, &shop, &s, job(10_000))
        .await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(BOX_UNAVAILABLE_TEXT));
    assert!(t0.elapsed() >= Duration::from_millis(1500), "it waited");
    let refused = w.actions("refused");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["dataset"], "shop");
    assert_eq!(refused[0]["reason"], BOX_UNAVAILABLE_TEXT);
    assert_eq!(w.box_dirs(), vec!["c1"]);
    // once crm's snapshot is released the waiting start gets the room
    drop(a);
    w.ctx
        .blind
        .calcboxes
        .run(&w.ctx, &shop, &s, job(10_000))
        .await
        .unwrap();
    let st = w.ctx.blind.calcboxes.status();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].dataset, "shop");
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_deletes_box_dir() {
    need_landlock!("stop_deletes_box_dir");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let records = w.state.join("blind/calc-records");
    let gone = |id: &str| !w.calc_run().join(id).exists() && !records.join(id).exists();
    // superseded
    let a = w.held("crm", "a", 0);
    w.run(&a, job(10_000)).await.unwrap();
    assert!(w.calc_run().join("c1/data.img").exists());
    assert!(w.calc_run().join("c1/root.qcow2").exists());
    assert!(w.calc_run().join("c1/ch.log").exists());
    assert!(records.join("c1").is_dir());
    drop(a);
    wait_until("the superseded stop", Duration::from_secs(10), || {
        gone("c1")
    })
    .await;
    // idle
    w.env().set(IDLE_SEAM, "800");
    let b = w.held("crm", "b", 10);
    w.run(&b, job(10_000)).await.unwrap();
    assert!(w.calc_run().join("c2/data.img").exists());
    wait_until("the idle stop", Duration::from_secs(10), || gone("c2")).await;
    w.env().remove(IDLE_SEAM);
    // a failed ping (a wedged guest)
    w.env().set("FAKE_CH_CALC_HANG_JOB", "1");
    let r = w.run(&b, job(200)).await;
    assert_eq!(r.unwrap_err(), BoxError::TimeCap);
    wait_until("the failed-ping stop", Duration::from_secs(15), || {
        gone("c3")
    })
    .await;
    let reasons: Vec<Value> = w
        .actions("stop")
        .iter()
        .map(|r| r["reason"].clone())
        .collect();
    assert_eq!(reasons, vec!["superseded", "idle", "failed"]);
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leftover_dirs_swept_at_start() {
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let left = w.calc_run().join("c7");
    std::fs::create_dir_all(&left).unwrap();
    for f in ["data.img", "root.qcow2", "ch.log", "serial.log"] {
        std::fs::write(left.join(f), b"leftover").unwrap();
    }
    let rec = w.state.join("blind/calc-records/c7");
    std::fs::create_dir_all(&rec).unwrap();
    // not a box dir: kept
    std::fs::create_dir_all(w.calc_run().join("keep")).unwrap();
    w.ctx.blind.calcboxes.sweep(&w.ctx);
    assert!(!left.exists());
    assert!(!rec.exists());
    assert!(w.calc_run().join("keep").is_dir());
    std::fs::remove_dir(w.calc_run().join("keep")).unwrap();
    w.done().await;
}

// ------------------------------------------------------------- verification

/// The key id of [`SEED`], as the store's resolver names it.
fn seed_key() -> String {
    sign::key_id(&sign::public_key(&SEED))
}

/// M2: an image that does not verify against `[blind.calc] image_keys` is
/// refused in `"box"` mode, in every mode of the daemon: the fixed text
/// `UNTRUSTED_CALC_IMAGE`, one `blind_calc_box {action: refused}` record,
/// and nothing started (no id taken, no calc dir, no box dir, no VMM).
async fn assert_untrusted_refused(o: Opts) {
    let locked = o.mode == Mode::Locked;
    let w = world(o);
    let held = w.held("crm", "a", 0);
    assert_eq!(
        w.ctx.blind.calcboxes.usable(&w.ctx),
        Err(UNTRUSTED_CALC_IMAGE)
    );
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(UNTRUSTED_CALC_IMAGE));
    let refused = w.actions("refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["reason"], UNTRUSTED_CALC_IMAGE);
    assert!(refused[0]["image"].is_null(), "{}", refused[0]);
    assert!(w.actions("start").is_empty());
    // before any VMM start: no id taken, no calc dir, no box dir
    assert!(!w.state.join("blind/calc-ids").exists());
    assert!(!w.state.join("blind/calc-records").exists());
    if locked {
        assert!(!w.root.join("lockroot/var/lib/saiife-box/calc").exists());
    } else {
        assert!(!w.calc_run().exists());
    }
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_unsigned_refused() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        mode: Mode::Locked,
        signer: None,
        ..Opts::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_key_refused_locked() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        mode: Mode::Locked,
        signer: Some(OTHER_SEED),
        ..Opts::default()
    })
    .await;
}

/// M2 supersedes R53-5's personal clause: personal mode never runs an
/// unsigned image either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_unsigned_refused() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        signer: None,
        ..Opts::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_unknown_key_refused() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        signer: Some(OTHER_SEED),
        ..Opts::default()
    })
    .await;
}

/// No `image_keys` at all: no image is trusted, a signed one neither
/// (fail closed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_image_keys_refuses_signed() {
    let _g = SEAMS.lock().await;
    assert_untrusted_refused(Opts {
        calc: String::new(),
        ..Opts::default()
    })
    .await;
}

/// M2: the store a box boots through pins `[blind.calc] image_keys` as
/// they are now: a new key set is used at the next start, and an image
/// only the old set trusted is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn image_keys_change_takes_effect() {
    need_landlock!("image_keys_change_takes_effect");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    assert_eq!(w.run(&held, job(10_000)).await.unwrap().key, seed_key());
    w.ctx.blind.calcboxes.stop_all().await;
    let paths = calcbox_fx::image_paths(&w.state);
    let other = add_image(&w.root, &paths, "other shield image\n", Some(OTHER_SEED));
    let other_keys = format!("image_keys = [\"{}\"]\n", public_hex(&OTHER_SEED));
    w.set_calc(&format!("image = \"{other}\"\n{other_keys}"));
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(b.image, other);
    assert_eq!(b.key, sign::key_id(&sign::public_key(&OTHER_SEED)));
    w.ctx.blind.calcboxes.stop_all().await;
    // the first image: its key is no longer pinned
    w.set_calc(&format!("image = \"{}\"\n{other_keys}", w.image));
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Unavailable(UNTRUSTED_CALC_IMAGE));
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_image_refused() {
    need_landlock!("stale_image_refused");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.env().set("FAKE_CH_CALC_PONG_BUMP", "1");
    let held = w.held("crm", "a", 0);
    let r = w.run(&held, job(10_000)).await;
    assert_eq!(r.unwrap_err(), BoxError::Stale);
    let refused = w.actions("refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["reason"], IMAGE_STALE_TEXT);
    assert!(w.actions("start").is_empty());
    // the box was stopped and its dir removed
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    assert!(w.ctx.blind.calcboxes.status().is_empty());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hung_guest_restarts() {
    need_landlock!("hung_guest_restarts");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.env().set("FAKE_CH_CALC_HANG_JOB", "1");
    let held = w.held("crm", "a", 0);
    let t0 = Instant::now();
    let r = w.run(&held, job(200)).await;
    let took = t0.elapsed();
    assert_eq!(r.unwrap_err(), BoxError::TimeCap);
    // wall + 5 s guest slack + 2 s vsock slack, on the daemon's timer
    assert!(took >= Duration::from_millis(7_200), "{took:?}");
    assert!(took < Duration::from_secs(15), "{took:?}");
    // the post-timeout ping failed: the box is stopped
    wait_until("the box to stop", Duration::from_secs(15), || {
        w.box_dirs().is_empty()
    })
    .await;
    // the next run boots a new VMM
    w.env().remove("FAKE_CH_CALC_HANG_JOB");
    let b = w.run(&held, job(10_000)).await.unwrap();
    assert!(matches!(b.answer, CalcAnswer::Ok { .. }), "{b:?}");
    assert_eq!(w.box_dirs(), vec!["c2"]);
    assert_eq!(w.actions("start").len(), 2);
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_disk_checked_each_boot() {
    need_landlock!("data_disk_checked_each_boot");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    w.env().set(IDLE_SEAM, "800");
    let held = w.held("crm", "a", 0);
    let first = w.run(&held, job(10_000)).await.unwrap();
    wait_until("the idle stop", Duration::from_secs(10), || {
        w.box_dirs().is_empty()
    })
    .await;
    w.env().remove(IDLE_SEAM);
    // a changed data.img where the next box of the same key will be
    let next = w.calc_run().join("c2");
    std::fs::create_dir_all(&next).unwrap();
    std::fs::write(next.join("data.img"), b"changed data, never booted").unwrap();
    let again = w.run(&held, job(10_000)).await.unwrap();
    assert_eq!(norm(&first.answer), norm(&again.answer));
    // rebuilt from the held file
    let want = sha256_file(held.path()).unwrap();
    assert_eq!(sha256_file(&next.join("data.img")).unwrap(), want);
    let starts = w.actions("start");
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1]["data_sha256"], want.as_str());
    w.done().await;
}

#[cfg(not(feature = "boxes"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calc_box_only_build_imports_images() {
    use saiife_daemon::box_ops;
    use saiife_daemon::ops::{dispatch, dispatch_conn, Conn};
    use saiife_ipc::msg::Request;
    use saiife_ipc::peer::PeerCred;
    use serde_json::json;
    use std::os::fd::OwnedFd;
    let _g = SEAMS.lock().await;
    let tmp = scratch();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let _env = seams(&root);
    let state = root.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let audit = root.join("audit");
    std::fs::create_dir_all(&audit).unwrap();
    let envf = |k: &str| std::env::var_os(k);
    // the image store is there in a calc-box-only build
    let paths = box_ops::image_paths(&state, &Mode::Personal, &envf).expect("image paths");
    // every agent box op: not enabled
    let why = match box_ops::build_with(&state, &Mode::Personal, &root.join("c.toml"), &envf) {
        Ok(Err(why)) => why,
        _ => panic!("boxes came up in a calc-box-only build"),
    };
    assert!(why.contains(box_ops::NOT_ENABLED), "{why}");
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: "personal".into(),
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
    let dirs: Arc<dyn Directory + Send + Sync> = Arc::new(FixedDirectory::from_text(
        "me:x:1000:1000::/home/me:/bin/sh\n",
        "",
    ));
    let me = rustix::process::getuid().as_raw();
    let ctx = Arc::new(Ctx::new(CtxInit {
        audit_dir: audit,
        mode: Mode::Personal,
        own_uid: me,
        own_user: "me".into(),
        box_images: Some(paths.clone()),
        box_unavailable: Some(why.clone()),
        ..CtxInit::minimal(handle, cfg, dirs, &state)
    }));
    let peer = PeerCred {
        uid: me,
        gid: me,
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    };
    let raw = root.join("shield.raw");
    std::fs::write(&raw, "shield image\n").unwrap();
    let mut m = shield_manifest(&sha256_file(&raw).unwrap(), "2026-12-01T00:00:00Z");
    sign::sign(&mut m, &SEED);
    let conn = Conn::new(peer.clone(), None);
    let fd: OwnedFd = std::fs::File::open(&raw).unwrap().into();
    *conn.fds.lock().unwrap() = vec![fd];
    let a = dispatch_conn(
        &ctx,
        &conn,
        Request {
            id: 1,
            op: "box.image.import".into(),
            args: json!({"manifest": serde_json::to_value(&m).unwrap(), "default": false})
                .as_object()
                .cloned()
                .unwrap(),
        },
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(paths.records.join(format!("{}.json", m.id)).exists());
    for op in ["box.list", "box.spawn"] {
        let a = dispatch(
            &ctx,
            &peer,
            Request {
                id: 2,
                op: op.into(),
                args: json!({"template": "claude-code", "repo": "r", "task": "t"})
                    .as_object()
                    .cloned()
                    .unwrap(),
            },
        )
        .await;
        assert_eq!(a["error"], "unavailable", "{op}: {a}");
        assert!(
            a["message"]
                .as_str()
                .unwrap()
                .contains(box_ops::NOT_ENABLED),
            "{op}: {a}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reason_has_no_ch_log() {
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    const MARKER: &str = "p53-ch-log-marker-Østergård";
    w.env().set("FAKE_CH_STDERR", MARKER);
    w.env().set("FAKE_CH_EXIT_AT_START", "3");
    let held = w.held("crm", "a", 0);
    let r = w.run(&held, job(10_000)).await;
    let e = r.unwrap_err();
    assert_eq!(e, BoxError::Unavailable(BOX_UNAVAILABLE_TEXT));
    assert!(!format!("{e:?}").contains(MARKER));
    let all = serde_json::to_string(&w.records()).unwrap();
    assert!(!all.contains(MARKER), "{all}");
    assert_eq!(w.actions("refused")[0]["reason"], BOX_UNAVAILABLE_TEXT);
    let st = serde_json::to_string(&w.ctx.blind.calcboxes.status()).unwrap();
    assert!(!st.contains(MARKER), "{st}");
    // the failed box left nothing, its ch.log included
    assert_eq!(w.box_dirs(), Vec::<String>::new());
    w.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_hold_no_paths_or_values() {
    need_landlock!("records_hold_no_paths_or_values");
    let _g = SEAMS.lock().await;
    let w = world(Opts::default());
    let held = w.held("crm", "a", 0);
    w.run(&held, job(10_000)).await.unwrap();
    let dsdir = w.dataset_dir("crm").display().to_string();
    let root = w.root.display().to_string();
    w.ctx.blind.calcboxes.stop_all().await;
    let recs = w.records();
    assert_eq!(recs.len(), 2, "a start and a stop: {recs:?}");
    for r in &recs {
        let s = r.to_string();
        for bad in [
            dsdir.as_str(),
            root.as_str(),
            "snapshot.sqlite",
            "Soren",
            "Hansen",
            "Aarhus",
            "p53-t2-name",
            BALANCE,
        ] {
            assert!(!s.contains(bad), "{bad} in {s}");
        }
        assert_eq!(r["dataset"], "crm");
        assert_eq!(r["input"], "blind_calc_box crm");
    }
    w.done().await;
}
